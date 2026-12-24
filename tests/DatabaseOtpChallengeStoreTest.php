<?php

declare(strict_types=1);

namespace Componenta\Auth\Otp\Tests;

use Componenta\Auth\Otp\DatabaseOtpChallengeStore;
use Componenta\Auth\Otp\OtpChallengeManager;
use Componenta\Auth\Otp\OtpChannel;
use Componenta\Auth\Otp\OtpCodeGenerator;
use Componenta\Auth\Otp\OtpCodeMac;
use Componenta\Auth\Otp\OtpConfig;
use Componenta\Auth\Otp\OtpIssueThrottledException;
use Componenta\Auth\Otp\OtpPurpose;
use Componenta\Auth\Otp\OtpVerificationStatus;
use Componenta\Auth\Otp\Tests\Support\SqliteDatabaseFixture;
use Componenta\Clock\FrozenClock;
use Componenta\Identity\Uuid;
use Componenta\Identity\UuidFactory;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class DatabaseOtpChallengeStoreTest extends TestCase
{
    public function testSuccessfulCodeIsSingleUse(): void
    {
        self::requireSqlite();
        $manager = self::manager(new OtpConfig(resendCooldownSeconds: 0));
        $issue = $manager->issue(
            Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789aaa'),
            Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc'),
            new OtpPurpose('authentication'),
            new OtpChannel('email'),
            '018f6d5d-3f7a-7a9b-8c2f-123456789def',
        );

        self::assertSame(
            OtpVerificationStatus::Verified,
            $manager->verify(
                $issue->challenge->uuid,
                $issue->challenge->purpose,
                $issue->challenge->binding,
                $issue->code,
            )->status,
        );
        self::assertSame(
            OtpVerificationStatus::Invalid,
            $manager->verify(
                $issue->challenge->uuid,
                $issue->challenge->purpose,
                $issue->challenge->binding,
                $issue->code,
            )->status,
        );
    }

    public function testAggregateFailuresSurviveNewChallenge(): void
    {
        self::requireSqlite();
        $config = new OtpConfig(
            ttlSeconds: 30,
            maxAttempts: 5,
            resendCooldownSeconds: 0,
            aggregateFailureLimit: 2,
            aggregateWindowSeconds: 60,
        );
        $clock = new FrozenClock('2030-01-01T00:00:00+00:00', 'UTC');
        $manager = self::manager($config, $clock);
        $subject = Uuid::fromString(
            '018f6d5d-3f7a-7a9b-8c2f-123456789abc',
        );
        $purpose = new OtpPurpose('authentication');
        $channel = new OtpChannel('email');
        $binding = '018f6d5d-3f7a-7a9b-8c2f-123456789def';
        $first = $manager->issue(
            Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789aa1'),
            $subject,
            $purpose,
            $channel,
            $binding,
        );

        self::assertSame(
            OtpVerificationStatus::Invalid,
            $manager->verify(
                $first->challenge->uuid,
                $purpose,
                $binding,
                strtr($first->code, '0123456789', '1234567890'),
            )->status,
        );

        $second = $manager->issue(
            Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789aa2'),
            $subject,
            $purpose,
            $channel,
            $binding,
        );

        self::assertSame(
            OtpVerificationStatus::RateLimited,
            $manager->verify(
                $second->challenge->uuid,
                $purpose,
                $binding,
                strtr($second->code, '0123456789', '1234567890'),
            )->status,
        );
        self::assertSame(
            OtpVerificationStatus::RateLimited,
            $manager->verify(
                $second->challenge->uuid,
                $purpose,
                $binding,
                $second->code,
            )->status,
        );

        $nextId = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789aa3');
        $clock->advance('+59 seconds');
        try {
            $manager->issue($nextId, $subject, $purpose, $channel, $binding);
            self::fail('Expiry must not release failed attempts before the aggregate window ends.');
        } catch (OtpIssueThrottledException $exception) {
            self::assertSame('OTP attempt budget is fully allocated.', $exception->getMessage());
        }

        $clock->advance('+1 second');
        $next = $manager->issue($nextId, $subject, $purpose, $channel, $binding);
        self::assertSame(
            OtpVerificationStatus::Verified,
            $manager->verify($nextId, $purpose, $binding, $next->code)->status,
        );
    }

    public function testReplacementOnlyConsumesChallengesWithTheExactBinding(): void
    {
        self::requireSqlite();
        $uuids = new UuidFactory();
        $subject = $uuids->generate();
        $purpose = new OtpPurpose('authentication');
        $channel = new OtpChannel('email');
        $manager = self::manager(new OtpConfig(maxAttempts: 1, resendCooldownSeconds: 0, aggregateFailureLimit: 2));
        $first = $manager->issue($uuids->generate(), $subject, $purpose, $channel, 'café');
        $other = $manager->issue($uuids->generate(), $subject, $purpose, $channel, 'café ');
        $replacement = $manager->issue($uuids->generate(), $subject, $purpose, $channel, 'café');

        self::assertSame(OtpVerificationStatus::Invalid, $manager->verify(
            $first->challenge->uuid, $purpose, 'café', $first->code,
        )->status);
        self::assertSame(OtpVerificationStatus::Verified, $manager->verify(
            $other->challenge->uuid, $purpose, 'café ', $other->code,
        )->status);
        self::assertSame(OtpVerificationStatus::Verified, $manager->verify(
            $replacement->challenge->uuid, $purpose, 'café', $replacement->code,
        )->status);
    }

    public function testDifferentChannelsShareCapacityAndKeepTheirOwnReservedAttempts(): void
    {
        self::requireSqlite();
        $uuids = new UuidFactory();
        $subject = $uuids->generate();
        $purpose = new OtpPurpose('authentication');
        $manager = self::manager(new OtpConfig(maxAttempts: 2, resendCooldownSeconds: 0, aggregateFailureLimit: 3));
        $email = $manager->issue($uuids->generate(), $subject, $purpose, new OtpChannel('email'), 'browser');
        $sms = $manager->issue($uuids->generate(), $subject, $purpose, new OtpChannel('sms'), 'another-browser');

        self::assertSame(OtpVerificationStatus::Invalid, $manager->verify(
            $sms->challenge->uuid, $purpose, $sms->challenge->binding,
            strtr($sms->code, '0123456789', '1234567890'),
        )->status);
        self::assertSame(OtpVerificationStatus::Invalid, $manager->verify(
            $sms->challenge->uuid, $purpose, $sms->challenge->binding, $sms->code,
        )->status, 'The second challenge receives only the one unreserved attempt.');
        self::assertSame(OtpVerificationStatus::Verified, $manager->verify(
            $email->challenge->uuid, $purpose, $email->challenge->binding, $email->code,
        )->status);
    }

    /** @return iterable<string, array{bool}> */
    public static function reservationReleaseCases(): iterable
    {
        yield 'expiry' => [false];
        yield 'revocation' => [true];
    }

    #[DataProvider('reservationReleaseCases')]
    public function testUnusedAttemptsAreReleasedWhenAChallengeEnds(bool $revoke): void
    {
        self::requireSqlite();
        $clock = new FrozenClock('2030-01-01T00:00:00+00:00', 'UTC');
        $manager = self::manager(new OtpConfig(ttlSeconds: 30, resendCooldownSeconds: 0, aggregateFailureLimit: 1), $clock);
        $uuids = new UuidFactory();
        $subject = $uuids->generate();
        $purpose = new OtpPurpose('authentication');
        $channel = new OtpChannel('email');
        $first = $manager->issue($uuids->generate(), $subject, $purpose, $channel, 'first');

        $nextId = $uuids->generate();
        try {
            $manager->issue($nextId, $subject, $purpose, $channel, 'next');
            self::fail('A new challenge cannot reserve an already allocated attempt.');
        } catch (OtpIssueThrottledException $exception) {
            self::assertSame('OTP attempt budget is fully allocated.', $exception->getMessage());
        }

        if ($revoke) {
            $manager->revoke($first->challenge->uuid);
        } else {
            $clock->advance('+30 seconds');
        }

        $next = $manager->issue($nextId, $subject, $purpose, $channel, 'next');
        self::assertSame(OtpVerificationStatus::Verified, $manager->verify($nextId, $purpose, 'next', $next->code)->status);
        self::assertSame(OtpVerificationStatus::Invalid, $manager->verify(
            $first->challenge->uuid, $purpose, 'first', $first->code,
        )->status);
    }

    public function testResendCooldownCannotBeBypassedWithNewBinding(): void
    {
        self::requireSqlite();
        $manager = self::manager(new OtpConfig(
            resendCooldownSeconds: 30,
        ));
        $subject = Uuid::fromString(
            '018f6d5d-3f7a-7a9b-8c2f-123456789abc',
        );
        $purpose = new OtpPurpose('authentication');
        $channel = new OtpChannel('email');

        $manager->issue(
            Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789aa1'),
            $subject,
            $purpose,
            $channel,
            'binding-a',
        );

        $this->expectException(OtpIssueThrottledException::class);

        $manager->issue(
            Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789aa2'),
            $subject,
            $purpose,
            $channel,
            'binding-b',
        );
    }

    public function testIssueBudgetSurvivesDifferentBindings(): void
    {
        self::requireSqlite();
        $manager = self::manager(new OtpConfig(
            maxAttempts: 1,
            resendCooldownSeconds: 0,
            maxIssuesPerWindow: 2,
            issueWindowSeconds: 3600,
        ));
        $subject = Uuid::fromString(
            '018f6d5d-3f7a-7a9b-8c2f-123456789abc',
        );
        $purpose = new OtpPurpose('authentication');
        $channel = new OtpChannel('email');

        foreach ([
            ['018f6d5d-3f7a-7a9b-8c2f-123456789aa1', 'binding-a'],
            ['018f6d5d-3f7a-7a9b-8c2f-123456789aa2', 'binding-b'],
        ] as [$challenge, $binding]) {
            $manager->issue(
                Uuid::fromString($challenge),
                $subject,
                $purpose,
                $channel,
                $binding,
            );
        }

        $this->expectException(OtpIssueThrottledException::class);

        $manager->issue(
            Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789aa3'),
            $subject,
            $purpose,
            $channel,
            'binding-c',
        );
    }

    public function testResendCooldownIsSerialized(): void
    {
        self::requireSqlite();
        $manager = self::manager(new OtpConfig(
            resendCooldownSeconds: 30,
        ));
        $subject = Uuid::fromString(
            '018f6d5d-3f7a-7a9b-8c2f-123456789abc',
        );
        $purpose = new OtpPurpose('authentication');
        $channel = new OtpChannel('email');
        $binding = '018f6d5d-3f7a-7a9b-8c2f-123456789def';

        $manager->issue(
            Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789aa1'),
            $subject,
            $purpose,
            $channel,
            $binding,
        );

        $this->expectException(OtpIssueThrottledException::class);

        $manager->issue(
            Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789aa2'),
            $subject,
            $purpose,
            $channel,
            $binding,
        );
    }

    public function testInvalidStoredExpiryCannotAuthorizeOtp(): void
    {
        self::requireSqlite();
        $database = SqliteDatabaseFixture::create();
        $clock = new FrozenClock('2030-01-01T00:00:00Z', 'UTC');
        $manager = new OtpChallengeManager(
            new DatabaseOtpChallengeStore($database, $clock),
            new OtpCodeGenerator(),
            new OtpCodeMac(str_repeat('k', 32)),
            $clock,
            new OtpConfig(resendCooldownSeconds: 0),
        );
        $purpose = new OtpPurpose('authentication');
        $issue = $manager->issue(
            Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789aaa'),
            Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc'),
            $purpose,
            new OtpChannel('email'),
            'binding',
        );

        foreach (['2030-02-30 00:00:00', '2030-01-01 24:00:00.000000'] as $expiry) {
            $database->update('auth_otp_challenges')->values(['expires_at' => $expiry])->run();
            try {
                $manager->verify($issue->challenge->uuid, $purpose, 'binding', $issue->code);
                self::fail('Invalid stored expiry was accepted.');
            } catch (\UnexpectedValueException $exception) {
                self::assertSame('Persisted OTP timestamp is invalid.', $exception->getMessage());
            }
            self::assertSame(1, $database->select()->from('auth_otp_challenges')->where('consumed_at', null)->where('attempts', 0)->count());
        }

        $database->update('auth_otp_challenges')->values(['expires_at' => '2030-01-01 00:05:00.1'])->run();
        self::assertSame(OtpVerificationStatus::Verified, $manager->verify(
            $issue->challenge->uuid, $purpose, 'binding', $issue->code,
        )->status);
    }

    private static function manager(OtpConfig $config, ?FrozenClock $clock = null): OtpChallengeManager
    {
        $clock ??= new FrozenClock('2030-01-01T00:00:00+00:00', 'UTC');

        return new OtpChallengeManager(
            new DatabaseOtpChallengeStore(
                SqliteDatabaseFixture::create(),
                $clock,
            ),
            new OtpCodeGenerator(),
            new OtpCodeMac(str_repeat('k', 32)),
            $clock,
            $config,
        );
    }

    private static function requireSqlite(): void
    {
        if (!extension_loaded('pdo_sqlite')) {
            self::markTestSkipped('pdo_sqlite is required.');
        }
    }
}
