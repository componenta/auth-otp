<?php

declare(strict_types=1);

namespace Componenta\Auth\Otp\Tests;

use Componenta\Auth\Otp\DatabaseOtpChallengeStore;
use Componenta\Auth\Otp\OtpChallenge;
use Componenta\Auth\Otp\OtpChannel;
use Componenta\Auth\Otp\OtpConfig;
use Componenta\Auth\Otp\OtpPurpose;
use Componenta\Auth\Otp\OtpVerificationStatus;
use Componenta\Clock\FrozenClock;
use Componenta\Identity\UuidFactory;
use Cycle\Database\Config\SQLiteDriverConfig;
use Cycle\Database\Database;
use Cycle\Database\Driver\SQLite\SQLiteDriver;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class AttemptAccountingRaceTest extends TestCase
{
    /** @return iterable<string, array{string}> */
    public static function boundaries(): iterable
    {
        yield 'revoked before mutex acquisition' => ['lock'];
        yield 'revoked before attempt write' => ['write'];
        yield 'live wrong proof' => ['live'];
    }

    #[DataProvider('boundaries')]
    public function testOnlyARecordedAttemptSpendsTheAggregateBudget(string $boundary): void
    {
        if (!extension_loaded('pdo_sqlite')) {
            self::markTestSkipped('pdo_sqlite is required.');
        }

        $driver = AttemptAccountingDriver::create(new SQLiteDriverConfig());
        $database = new Database('otp-race', '', $driver);
        $schema = file_get_contents(dirname(__DIR__) . '/resources/schema/sqlite.sql');
        self::assertIsString($schema);
        foreach (array_filter(array_map('trim', explode(';', $schema))) as $sql) {
            $database->execute($sql);
        }

        $clock = new FrozenClock('2030-01-01T00:00:00Z', 'UTC');
        $store = new DatabaseOtpChallengeStore($database, $clock);
        $uuids = new UuidFactory();
        $subject = $uuids->generate();
        $purpose = new OtpPurpose('authentication');
        $channel = new OtpChannel('email');
        $config = new OtpConfig(resendCooldownSeconds: 0, aggregateFailureLimit: 1);
        $challenge = new OtpChallenge(
            $uuids->generate(), $subject, $purpose, $channel, 'browser',
            $clock->now(), $clock->now()->modify('+300 seconds'),
        );
        $other = new OtpChallenge(
            $uuids->generate(), $subject, $purpose, $channel, 'another-browser',
            $clock->now(), $clock->now()->modify('+300 seconds'),
        );
        $correct = str_repeat('a', 64);
        $incorrect = str_repeat('b', 64);
        $store->issue($challenge, $correct, $config);
        $store->issue($other, $correct, $config);
        if ($boundary !== 'live') {
            $driver->boundary = $boundary;
            $driver->beforeWrite = static fn() => $store->revoke($challenge->uuid);
        }

        $result = $store->verify($challenge->uuid, $challenge->binding, $incorrect, $config);
        $live = $boundary === 'live';
        self::assertSame(!$live, $driver->triggered);
        self::assertSame($live ? OtpVerificationStatus::RateLimited : OtpVerificationStatus::Invalid, $result->status);
        $row = $database->select()->from('auth_otp_challenges')
            ->where('uuid', $challenge->uuid->toString())->run()->fetch();
        self::assertIsArray($row);
        self::assertSame($live ? 1 : 0, (int) $row['attempts']);
        self::assertSame(!$live, $row['consumed_at'] !== null);
        $budget = $database->select()->from('auth_otp_failure_budgets')
            ->where('subject_uuid', $subject->toString())->where('purpose', $purpose->value)->run()->fetch();
        self::assertIsArray($budget);
        self::assertSame($live ? 1 : 0, (int) $budget['failures']);
        self::assertSame(
            $live ? OtpVerificationStatus::RateLimited : OtpVerificationStatus::Verified,
            $store->verify($other->uuid, $other->binding, $correct, $config)->status,
        );
    }
}

/** A deterministic write interleaving, not a simulation of native lock contention. */
final class AttemptAccountingDriver extends SQLiteDriver
{
    public string $boundary = '';
    public ?\Closure $beforeWrite = null;
    public bool $triggered = false;

    #[\Override]
    public function execute(string $query, array $parameters = []): int
    {
        $matches = str_starts_with(ltrim($query), 'UPDATE') && match ($this->boundary) {
            'lock' => str_contains($query, 'auth_otp_failure_budgets') && str_contains($query, 'lock_version + 1'),
            'write' => str_contains($query, 'auth_otp_challenges') && str_contains($query, 'attempts + 1'),
            default => false,
        };
        if ($matches && $this->beforeWrite !== null) {
            $action = $this->beforeWrite;
            $this->beforeWrite = null;
            $this->triggered = true;
            $action();
        }

        return parent::execute($query, $parameters);
    }
}
