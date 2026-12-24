<?php

declare(strict_types=1);

namespace Componenta\Auth\Otp\Tests;

use Componenta\Auth\Otp\DatabaseOtpChallengeStore;
use Componenta\Auth\Otp\OtpChallenge;
use Componenta\Auth\Otp\OtpChallengeManager;
use Componenta\Auth\Otp\OtpChannel;
use Componenta\Auth\Otp\OtpCodeGenerator;
use Componenta\Auth\Otp\OtpCodeMac;
use Componenta\Auth\Otp\OtpConfig;
use Componenta\Auth\Otp\OtpIssue;
use Componenta\Auth\Otp\OtpPurpose;
use Componenta\Auth\Otp\OtpSubmission;
use Componenta\Auth\Otp\OtpVerificationStatus;
use Componenta\Auth\Otp\Tests\Support\SqliteDatabaseFixture;
use Componenta\Clock\FrozenClock;
use Componenta\Identity\Uuid;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class OtpCodeLengthTest extends TestCase
{
    /** @return iterable<string, array{int}> */
    public static function supportedCodeLengths(): iterable
    {
        foreach ([6, 7, 8] as $digits) {
            yield "digits-{$digits}" => [$digits];
        }
    }

    #[DataProvider('supportedCodeLengths')]
    public function testGeneratesExactlyTheConfiguredNumericLength(int $digits): void
    {
        $config = new OtpConfig(digits: $digits);
        $generator = new OtpCodeGenerator();

        for ($attempt = 0; $attempt < 20; ++$attempt) {
            $code = $generator->generate($config->digits);
            self::assertSame($digits, strlen($code));
            self::assertMatchesRegularExpression('/\A[0-9]{' . $digits . '}\z/D', $code);
        }
    }

    /** @return iterable<string, array{int}> */
    public static function unsupportedCodeLengths(): iterable
    {
        foreach ([0, 3, 4, 5, 9, 12] as $digits) {
            yield "digits-{$digits}" => [$digits];
        }
    }

    #[DataProvider('unsupportedCodeLengths')]
    public function testRejectsUnsupportedConfiguration(int $digits): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new OtpConfig(digits: $digits);
    }

    #[DataProvider('unsupportedCodeLengths')]
    public function testRejectsUnsupportedGeneration(int $digits): void
    {
        $this->expectException(\InvalidArgumentException::class);
        (new OtpCodeGenerator())->generate($digits);
    }

    /** @return iterable<string, array{string}> */
    public static function invalidCodes(): iterable
    {
        yield 'four digits' => ['0123'];
        yield 'five digits' => ['01234'];
        yield 'nine digits' => ['012345678'];
        yield 'non-decimal' => ['12345a'];
        yield 'trailing newline' => ["012345\n"];
    }

    #[DataProvider('invalidCodes')]
    public function testRejectsInvalidSubmission(string $code): void
    {
        $id = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789aaa');

        $this->expectException(\InvalidArgumentException::class);
        new OtpSubmission($id, $code);
    }

    #[DataProvider('invalidCodes')]
    public function testRejectsInvalidIssue(string $code): void
    {
        $now = new \DateTimeImmutable('2030-01-01T00:00:00Z');
        $challenge = new OtpChallenge(
            Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789aaa'),
            Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc'),
            new OtpPurpose('authentication'), new OtpChannel('email'), 'binding',
            $now, $now->modify('+5 minutes'),
        );

        $this->expectException(\InvalidArgumentException::class);
        new OtpIssue($challenge, $code);
    }

    #[DataProvider('supportedCodeLengths')]
    public function testSubmissionPreservesLeadingZeros(int $digits): void
    {
        $code = str_repeat('0', $digits - 1) . '1';
        $id = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc');

        self::assertSame($code, (new OtpSubmission($id, $code))->code);
    }

    #[DataProvider('supportedCodeLengths')]
    public function testConfiguredChallengesVerifyOnce(int $digits): void
    {
        if (!extension_loaded('pdo_sqlite')) {
            self::markTestSkipped('pdo_sqlite is required.');
        }
        $clock = new FrozenClock('2030-01-01T00:00:00+00:00', 'UTC');
        $manager = new OtpChallengeManager(
            new DatabaseOtpChallengeStore(SqliteDatabaseFixture::create(), $clock),
            new OtpCodeGenerator(),
            new OtpCodeMac(str_repeat('k', 32)),
            $clock,
            new OtpConfig(digits: $digits, resendCooldownSeconds: 0),
        );
        $purpose = new OtpPurpose('authentication');
        $binding = 'login-browser-binding';
        $issue = $manager->issue(
            Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789aaa'),
            Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc'),
            $purpose, new OtpChannel('email'), $binding,
        );
        self::assertSame($digits, strlen($issue->code));
        self::assertSame($issue->code, (new OtpSubmission($issue->challenge->uuid, $issue->code))->code);
        self::assertSame(
            OtpVerificationStatus::Verified,
            $manager->verify($issue->challenge->uuid, $purpose, $binding, $issue->code)->status,
        );
        self::assertSame(
            OtpVerificationStatus::Invalid,
            $manager->verify($issue->challenge->uuid, $purpose, $binding, $issue->code)->status,
        );
    }

    public function testDefaultSecurityProfileRemainsSixDigits(): void
    {
        self::assertSame(6, (new OtpConfig())->digits);
    }
}
