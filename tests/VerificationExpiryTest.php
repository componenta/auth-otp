<?php

declare(strict_types=1);

namespace Componenta\Auth\Otp\Tests;

use Componenta\Auth\Otp\DatabaseOtpChallengeStore;
use Componenta\Auth\Otp\OtpChallenge;
use Componenta\Auth\Otp\OtpChannel;
use Componenta\Auth\Otp\OtpConfig;
use Componenta\Auth\Otp\OtpPurpose;
use Componenta\Auth\Otp\OtpVerificationStatus;
use Componenta\Auth\Otp\Tests\Support\SqliteDatabaseFixture;
use Componenta\Clock\FrozenClock;
use Componenta\Identity\UuidFactory;
use Cycle\Database\DatabaseInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Log\AbstractLogger;
use Psr\Log\LoggerAwareInterface;

final class VerificationExpiryTest extends TestCase
{
    /** @return iterable<string, array{string, int, OtpVerificationStatus}> */
    public static function claimDelays(): iterable
    {
        foreach (['UPDATE', 'Commit transaction'] as $boundary) {
            yield $boundary . ' finishes before expiry' => [$boundary, 29, OtpVerificationStatus::Verified];
            yield $boundary . ' finishes at expiry' => [$boundary, 30, OtpVerificationStatus::Invalid];
            yield $boundary . ' finishes after expiry' => [$boundary, 31, OtpVerificationStatus::Invalid];
        }
    }

    /** @return iterable<string, array{int, bool}> */
    public static function attemptBudgetDelays(): iterable
    {
        yield 'claim completes before expiry' => [29, true];
        yield 'claim completes at expiry' => [30, false];
        yield 'claim completes after expiry' => [31, false];
    }

    #[DataProvider('attemptBudgetDelays')]
    public function testExpiredCorrectClaimCannotResetExistingFailureBudget(int $delay, bool $accepted): void
    {
        if (!extension_loaded('pdo_sqlite')) {
            self::markTestSkipped('pdo_sqlite is required.');
        }

        $database = SqliteDatabaseFixture::create();
        $clock = new FrozenClock('2030-01-01T00:00:00Z', 'UTC');
        $store = new DatabaseOtpChallengeStore($database, $clock);
        $uuids = new UuidFactory();
        $subject = $uuids->generate();
        $purpose = new OtpPurpose('authentication');
        $channel = new OtpChannel('email');
        $config = new OtpConfig(resendCooldownSeconds: 0, aggregateFailureLimit: 2);
        $challenge = new OtpChallenge($uuids->generate(), $subject, $purpose, $channel, 'browser', $clock->now(), $clock->now()->modify('+30 seconds'));
        $other = new OtpChallenge($uuids->generate(), $subject, $purpose, $channel, 'other-browser', $clock->now(), $clock->now()->modify('+300 seconds'));
        $correct = str_repeat('a', 64);
        $wrong = str_repeat('b', 64);
        $store->issue($challenge, $correct, $config);
        $store->issue($other, $correct, $config);
        self::assertSame(OtpVerificationStatus::Invalid, $store->verify($challenge->uuid, $challenge->binding, $wrong, $config)->status);
        $driver = $database->getDriver(DatabaseInterface::WRITE);
        self::assertInstanceOf(LoggerAwareInterface::class, $driver);
        $logger = new class($clock, $delay) extends AbstractLogger {
            public bool $advanced = false;

            public function __construct(private FrozenClock $clock, private int $delay) {}

            public function log($level, string|\Stringable $message, array $context = []): void
            {
                $sql = (string) $message;
                if (!$this->advanced && str_starts_with($sql, 'UPDATE') && str_contains($sql, 'auth_otp_challenges')) {
                    $this->advanced = true;
                    $this->clock->advance(sprintf('+%d seconds', $this->delay));
                }
            }
        };
        $driver->setLogger($logger);

        $result = $store->verify($challenge->uuid, $challenge->binding, $correct, $config);
        self::assertTrue($logger->advanced, 'The challenge claim must cross the delayed boundary.');
        self::assertSame($accepted ? OtpVerificationStatus::Verified : OtpVerificationStatus::Invalid, $result->status);
        $budget = $database->select()->from('auth_otp_failure_budgets')->where('subject_uuid', $subject->toString())->where('purpose', $purpose->value)->run()->fetch();
        self::assertIsArray($budget);
        self::assertSame($accepted ? 0 : 1, (int) $budget['failures']);
        $row = $database->select()->from('auth_otp_challenges')->where('uuid', $challenge->uuid->toString())->run()->fetch();
        self::assertIsArray($row);
        self::assertNotNull($row['consumed_at']);
        $clock->freeze('2030-01-01T00:00:01Z');
        self::assertSame(OtpVerificationStatus::Invalid, $store->verify($challenge->uuid, $challenge->binding, $correct, $config)->status);
        self::assertSame(
            $accepted ? OtpVerificationStatus::Invalid : OtpVerificationStatus::RateLimited,
            $store->verify($other->uuid, $other->binding, $wrong, $config)->status,
        );
    }

    #[DataProvider('claimDelays')]
    public function testProofMustRemainUnexpiredWhenVerificationCompletes(
        string $boundary,
        int $delay,
        OtpVerificationStatus $status,
    ): void {
        if (!extension_loaded('pdo_sqlite')) {
            self::markTestSkipped('pdo_sqlite is required.');
        }

        $database = SqliteDatabaseFixture::create();
        $clock = new FrozenClock('2030-01-01T00:00:00Z', 'UTC');
        $store = new DatabaseOtpChallengeStore($database, $clock);
        $uuids = new UuidFactory();
        $challenge = new OtpChallenge(
            $uuids->generate(),
            $uuids->generate(),
            new OtpPurpose('authentication'),
            new OtpChannel('email'),
            'binding',
            $clock->now(),
            $clock->now()->modify('+30 seconds'),
        );
        $config = new OtpConfig();
        $verifier = str_repeat('a', 64);
        $store->issue($challenge, $verifier, $config);
        $driver = $database->getDriver(DatabaseInterface::WRITE);
        self::assertInstanceOf(LoggerAwareInterface::class, $driver);
        $logger = new class($clock, $boundary, $delay) extends AbstractLogger {
            public bool $advanced = false;

            public function __construct(
                private FrozenClock $clock,
                private string $boundary,
                private int $delay,
            ) {}

            public function log($level, string|\Stringable $message, array $context = []): void
            {
                $sql = (string) $message;

                if (
                    !$this->advanced
                    && str_starts_with($sql, $this->boundary)
                    && ($this->boundary !== 'UPDATE' || str_contains($sql, 'auth_otp_challenges'))
                ) {
                    $this->advanced = true;
                    $this->clock->advance(sprintf('+%d seconds', $this->delay));
                }
            }
        };
        $driver->setLogger($logger);

        $verification = $store->verify($challenge->uuid, $challenge->binding, $verifier, $config);

        self::assertTrue($logger->advanced, 'The verification must cross the delayed database boundary.');
        self::assertSame($status, $verification->status);
        self::assertSame(
            OtpVerificationStatus::Invalid,
            $store->verify($challenge->uuid, $challenge->binding, $verifier, $config)->status,
        );
    }
}
