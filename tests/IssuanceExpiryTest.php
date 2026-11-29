<?php

declare(strict_types=1);

namespace Componenta\Auth\Otp\Tests;

use Componenta\Auth\Otp\DatabaseOtpChallengeStore;
use Componenta\Auth\Otp\OtpChallenge;
use Componenta\Auth\Otp\OtpChannel;
use Componenta\Auth\Otp\OtpConfig;
use Componenta\Auth\Otp\OtpIssueThrottledException;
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

final class IssuanceExpiryTest extends TestCase
{
    /** @return iterable<string, array{string, int, bool}> */
    public static function issuanceDelays(): iterable
    {
        foreach (['lock', 'insert', 'commit'] as $boundary) {
            yield $boundary . ' before expiry' => [$boundary, 29, true];
            yield $boundary . ' at expiry' => [$boundary, 30, false];
            yield $boundary . ' after expiry' => [$boundary, 31, false];
        }
    }

    #[DataProvider('issuanceDelays')]
    public function testIssueDoesNotDeliverExpiredProofOrLoseCommittedBudget(string $boundary, int $delay, bool $accepted): void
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
        $config = new OtpConfig(resendCooldownSeconds: 0, maxIssuesPerWindow: 2);
        $previous = new OtpChallenge($uuids->generate(), $subject, $purpose, $channel, 'browser', $clock->now(), $clock->now()->modify('+300 seconds'));
        $store->issue($previous, str_repeat('a', 64), $config);
        $clock->advance('+1 second');
        $challenge = new OtpChallenge($uuids->generate(), $subject, $purpose, $channel, 'browser', $clock->now(), $clock->now()->modify('+30 seconds'));
        $verifier = str_repeat('b', 64);
        $driver = $database->getDriver(DatabaseInterface::WRITE);
        self::assertInstanceOf(LoggerAwareInterface::class, $driver);
        $logger = new class($clock, $boundary, $delay) extends AbstractLogger {
            public bool $advanced = false;
            public function __construct(private FrozenClock $clock, private string $boundary, private int $delay) {}
            public function log($level, string|\Stringable $message, array $context = []): void
            {
                $sql = (string) $message;
                $matches = match ($this->boundary) {
                    'lock' => str_starts_with($sql, 'UPDATE') && str_contains($sql, 'lock_version + 1'),
                    'insert' => str_starts_with($sql, 'INSERT') && str_contains($sql, 'auth_otp_challenges'),
                    'commit' => $sql === 'Commit transaction',
                    default => false,
                };
                if (!$this->advanced && $matches) {
                    $this->advanced = true;
                    $this->clock->advance(sprintf('+%d seconds', $this->delay));
                }
            }
        };
        $driver->setLogger($logger);
        $failure = null;
        try {
            $store->issue($challenge, $verifier, $config);
        } catch (\RuntimeException $exception) {
            $failure = $exception;
        }

        self::assertTrue($logger->advanced, 'The delayed issuance boundary must be reached.');
        $committed = $accepted || $boundary === 'commit';
        self::assertSame($committed ? 2 : 1, $database->table('auth_otp_challenges')->count());
        if ($accepted) {
            self::assertNull($failure);
            self::assertSame(OtpVerificationStatus::Verified, $store->verify($challenge->uuid, 'browser', $verifier, $config)->status);
        } else {
            self::assertInstanceOf(\RuntimeException::class, $failure);
            self::assertSame('OTP challenge expired before issuance completed.', $failure->getMessage());
            // An expired, committed proof cannot revive on clock regression.
            $clock->freeze('2030-01-01T00:00:02Z');
            self::assertSame(OtpVerificationStatus::Invalid, $store->verify($challenge->uuid, 'browser', $verifier, $config)->status);
        }
        self::assertSame(
            $committed ? OtpVerificationStatus::Invalid : OtpVerificationStatus::Verified,
            $store->verify($previous->uuid, 'browser', str_repeat('a', 64), $config)->status,
        );
        $retry = new OtpChallenge($uuids->generate(), $subject, $purpose, $channel, 'other-browser', $clock->now(), $clock->now()->modify('+300 seconds'));
        if ($committed) {
            $this->expectException(OtpIssueThrottledException::class);
        }
        $store->issue($retry, str_repeat('c', 64), $config);
        self::assertSame(2, $database->table('auth_otp_challenges')->count());
    }
}
