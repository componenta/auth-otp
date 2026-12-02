<?php

declare(strict_types=1);

namespace Componenta\Auth\Otp;

use Componenta\Identity\Uuid;
use Componenta\Identity\UuidInterface;
use Cycle\Database\DatabaseInterface;
use Cycle\Database\Injection\Fragment;
use Cycle\Database\Query\OnConflict;
use DateTimeImmutable;
use DateTimeZone;
use Psr\Clock\ClockInterface;

final readonly class DatabaseOtpChallengeStore implements OtpChallengeStoreInterface
{
    private const string CHALLENGE_TABLE = 'auth_otp_challenges';
    private const string BUDGET_TABLE = 'auth_otp_failure_budgets';
    private const string DATE_FORMAT = 'Y-m-d H:i:s.u';
    private const int MAX_CLEANUP = 10_000;

    public function __construct(
        private DatabaseInterface $database,
        private ClockInterface $clock,
    ) {}

    #[\Override]
    public function issue(
        OtpChallenge $challenge,
        #[\SensitiveParameter]
        string $verifier,
        OtpConfig $config,
    ): void {
        self::assertVerifier($verifier);

        $this->database->transaction(function () use (
            $challenge,
            $verifier,
            $config,
        ): void {
            $this->acquireBudgetLock(
                $challenge->subjectId,
                $challenge->purpose,
            );

            if ($challenge->expiresAt <= $this->now()) {
                throw new \RuntimeException('OTP challenge expired before issuance completed.');
            }

            $latest = $this->database->select('created_at')->withDriver(
                $this->database->getDriver(DatabaseInterface::WRITE),
                $this->database->getPrefix(),
            )
                ->from(self::CHALLENGE_TABLE)
                ->where('subject_uuid', $challenge->subjectId->toString())
                ->where('purpose', $challenge->purpose->value)
                ->where('channel', $challenge->channel->value)
                ->orderBy('created_at', 'DESC')
                ->limit(1)
                ->run()
                ->fetch();

            if (
                is_array($latest)
                && $config->resendCooldownSeconds > 0
                && $this->date(self::stringValue($latest, 'created_at'))
                    > $challenge->createdAt->modify(
                        sprintf('-%d seconds', $config->resendCooldownSeconds),
                    )
            ) {
                throw new OtpIssueThrottledException(
                    'OTP resend cooldown is active.',
                );
            }

            $cutoff = $challenge->createdAt->modify(
                sprintf('-%d seconds', $config->issueWindowSeconds),
            );
            $recentIssues = $this->database->select()->withDriver(
                $this->database->getDriver(DatabaseInterface::WRITE),
                $this->database->getPrefix(),
            )
                ->from(self::CHALLENGE_TABLE)
                ->where('subject_uuid', $challenge->subjectId->toString())
                ->where('purpose', $challenge->purpose->value)
                ->where('channel', $challenge->channel->value)
                ->where('created_at', '>', $this->format($cutoff))
                ->count();

            if ($recentIssues >= $config->maxIssuesPerWindow) {
                throw new OtpIssueThrottledException(
                    'OTP issue budget is exhausted.',
                );
            }

            $this->database->update(self::CHALLENGE_TABLE)
                ->where('subject_uuid', $challenge->subjectId->toString())
                ->where('purpose', $challenge->purpose->value)
                ->where('binding', $challenge->binding)
                ->where('consumed_at', null)
                ->values([
                    'consumed_at' => $this->format($challenge->createdAt),
                ])
                ->run();

            $now = $this->now();
            $this->resetExpiredBudget(
                $challenge->subjectId,
                $challenge->purpose,
                $now,
                $config,
            );
            $maxAttempts = min(
                $config->maxAttempts,
                $this->unreservedAttempts($challenge, $now, $config),
            );
            if ($maxAttempts < 1) {
                throw new OtpIssueThrottledException('OTP attempt budget is fully allocated.');
            }

            $this->database->insert(self::CHALLENGE_TABLE)->values([
                'uuid' => $challenge->uuid->toString(),
                'subject_uuid' => $challenge->subjectId->toString(),
                'purpose' => $challenge->purpose->value,
                'channel' => $challenge->channel->value,
                'binding' => $challenge->binding,
                'verifier' => $verifier,
                'attempts' => 0,
                'max_attempts' => $maxAttempts,
                'created_at' => $this->format($challenge->createdAt),
                'expires_at' => $this->format($challenge->expiresAt),
                'consumed_at' => null,
            ])->run();

            // Roll back the replacement and retain the old challenge if
            // the new proof cannot remain live through its write.
            if ($challenge->expiresAt <= $this->now()) {
                throw new \RuntimeException('OTP challenge expired before issuance completed.');
            }
        });

        $completedAt = $challenge->createdAt;
        try {
            $completedAt = max($completedAt, $this->now());
            if ($challenge->expiresAt <= $completedAt) {
                throw new \RuntimeException('OTP challenge expired before issuance completed.');
            }
        } catch (\Throwable $exception) {
            // A committed issue counts towards throttling, even if its proof
            // can no longer be delivered. Invalidate it without deleting
            // issuance history or consulting a potentially failed clock.
            $this->database->update(self::CHALLENGE_TABLE)
                ->where('uuid', $challenge->uuid->toString())
                ->where('subject_uuid', $challenge->subjectId->toString())
                ->where('purpose', $challenge->purpose->value)
                ->where('verifier', $verifier)
                ->where('consumed_at', null)
                ->values(['consumed_at' => $this->format($completedAt)])
                ->run();
            throw $exception;
        }
    }

    #[\Override]
    public function verify(
        UuidInterface $challengeId,
        string $binding,
        #[\SensitiveParameter]
        string $verifier,
        OtpConfig $config,
    ): OtpVerification {
        self::assertVerifier($verifier);

        [$verification, $expiresAt] = $this->database->transaction(function () use (
            $challengeId,
            $binding,
            $verifier,
            $config,
        ): array {
            $row = $this->database->select()->withDriver(
                $this->database->getDriver(DatabaseInterface::WRITE),
                $this->database->getPrefix(),
            )
                ->from(self::CHALLENGE_TABLE)
                ->where('uuid', $challengeId->toString())
                ->run()
                ->fetch();

            if (!is_array($row)) {
                return [OtpVerification::invalid(), null];
            }

            $subjectId = Uuid::fromString(
                self::stringValue($row, 'subject_uuid'),
            );
            $purpose = new OtpPurpose(
                self::stringValue($row, 'purpose'),
            );
            $this->acquireBudgetLock($subjectId, $purpose);

            // The first lookup only discovers the mutex key. Re-read under
            // that lock, using a current (locking) read on MVCC databases.
            // SQLite's compiler omits FOR UPDATE; its write lock is held.
            $row = $this->database->select()->withDriver(
                $this->database->getDriver(DatabaseInterface::WRITE),
                $this->database->getPrefix(),
            )
                ->from(self::CHALLENGE_TABLE)
                ->where('uuid', $challengeId->toString())
                ->where('subject_uuid', $subjectId->toString())
                ->where('purpose', $purpose->value)
                ->forUpdate()
                ->run()
                ->fetch();

            if (!is_array($row)) {
                return [OtpVerification::invalid(), null];
            }

            $channel = new OtpChannel(self::stringValue($row, 'channel'));
            // The lock and read can wait beyond the proof's expiry.
            $now = $this->now();
            $this->resetExpiredBudget($subjectId, $purpose, $now, $config);

            // Legacy challenges and a reduced configured limit can have more
            // outstanding attempts than the current budget can honor.
            if ($this->failureCount($subjectId, $purpose) >= $config->aggregateFailureLimit) {
                return [OtpVerification::rateLimited(), null];
            }

            $expiresAt = $this->date(self::stringValue($row, 'expires_at'));

            if (
                !hash_equals(self::stringValue($row, 'binding'), $binding)
                || ($row['consumed_at'] ?? null) !== null
                || $expiresAt <= $now
                || self::intValue($row, 'attempts')
                    >= self::intValue($row, 'max_attempts')
            ) {
                return [OtpVerification::invalid(), null];
            }

            if (
                hash_equals(
                    self::stringValue($row, 'verifier'),
                    $verifier,
                )
            ) {
                $affected = $this->database->update(self::CHALLENGE_TABLE)
                    ->where('uuid', $challengeId->toString())
                    ->where('subject_uuid', $subjectId->toString())
                    ->where('purpose', $purpose->value)
                    ->where('binding', $binding)
                    ->where('verifier', $verifier)
                    ->where('consumed_at', null)
                    ->where('attempts', '<', new Fragment('max_attempts'))
                    ->where('expires_at', '>', $this->format($now))
                    ->values(['consumed_at' => $this->format($now)])
                    ->run();

                if ($affected !== 1) {
                    return [OtpVerification::invalid(), null];
                }

                $claimedAt = max($now, $this->now());
                if ($expiresAt <= $claimedAt) {
                    // Commit consumption, not successful authentication. A
                    // clock correction must not revive the expired proof.
                    // Do not reset the subject's existing failed attempts.
                    return [OtpVerification::invalid(), null];
                }

                // Keep the mutex row: another request may already have passed
                // its no-op INSERT and be waiting to acquire this same lock.
                $this->database->update(self::BUDGET_TABLE)
                    ->where('subject_uuid', $subjectId->toString())
                    ->where('purpose', $purpose->value)
                    ->values([
                        'failures' => 0,
                        'window_started_at' => $this->format($claimedAt),
                    ])
                    ->run();

                return [OtpVerification::verified($subjectId, $channel), $expiresAt];
            }

            $affected = $this->database->update(self::CHALLENGE_TABLE)
                ->where('uuid', $challengeId->toString())
                ->where('subject_uuid', $subjectId->toString())
                ->where('purpose', $purpose->value)
                ->where('binding', $binding)
                ->where('verifier', self::stringValue($row, 'verifier'))
                ->where('consumed_at', null)
                ->where('attempts', '<', new Fragment('max_attempts'))
                ->where('expires_at', '>', $this->format($now))
                ->values(['attempts' => new Fragment('attempts + 1')])
                ->run();

            // A revoked, exhausted or replaced challenge must not spend
            // the subject's aggregate budget when no attempt was recorded.
            if ($affected !== 1) {
                return [OtpVerification::invalid(), null];
            }

            $failures = $this->recordFailure($subjectId, $purpose);

            return [
                $failures >= $config->aggregateFailureLimit
                    ? OtpVerification::rateLimited()
                    : OtpVerification::invalid(),
                null,
            ];
        });

        // Claiming the proof and committing its transaction can both wait.
        return $expiresAt !== null && $expiresAt <= $this->now()
            ? OtpVerification::invalid()
            : $verification;
    }

    #[\Override]
    public function revoke(UuidInterface $challengeId): void
    {
        $this->database->update(self::CHALLENGE_TABLE)
            ->where('uuid', $challengeId->toString())
            ->where('consumed_at', null)
            ->values(['consumed_at' => $this->format($this->now())])
            ->run();
    }

    #[\Override]
    public function cleanup(int $limit = 1000): int
    {
        if ($limit < 1 || $limit > self::MAX_CLEANUP) {
            throw new \InvalidArgumentException(
                'OTP cleanup limit is out of bounds.',
            );
        }

        $instant = $this->now();
        $now = $this->format($instant);
        // Expiry ends authentication validity, not the rolling issuance budget.
        $retentionCutoff = $this->format($instant->modify(
            sprintf('-%d seconds', OtpConfig::MAX_ISSUE_WINDOW_SECONDS),
        ));
        $rows = $this->database->select('uuid')->withDriver(
                $this->database->getDriver(DatabaseInterface::WRITE),
                $this->database->getPrefix(),
            )
            ->from(self::CHALLENGE_TABLE)
            ->where('created_at', '<=', $retentionCutoff)
            ->where(static function (mixed $query) use ($now): void {
                if (!$query instanceof \Cycle\Database\Query\SelectQuery) {
                    throw new \LogicException(
                        'Cycle must provide a SelectQuery.',
                    );
                }

                $query->where('expires_at', '<=', $now)
                    ->orWhere('consumed_at', '!=', null);
            })
            ->limit($limit)
            ->run()
            ->fetchAll();
        $ids = [];

        foreach ($rows as $row) {
            if (is_array($row) && is_string($row['uuid'] ?? null)) {
                $ids[] = $row['uuid'];
            }
        }

        return $ids === []
            ? 0
            : $this->database->delete(self::CHALLENGE_TABLE)
                ->where('uuid', 'IN', $ids)
                ->run();
    }

    private function acquireBudgetLock(
        UuidInterface $subjectId,
        OtpPurpose $purpose,
    ): void {
        $subject = $subjectId->toString();

        $this->database->insert(self::BUDGET_TABLE)->values([
            'subject_uuid' => $subject,
            'purpose' => $purpose->value,
            'failures' => 0,
            'window_started_at' => $this->format($this->now()),
            'lock_version' => 0,
        ])->onConflict(
            OnConflict::target('subject_uuid', 'purpose')->doNothing(),
        )->run();

        $affected = $this->database->update(self::BUDGET_TABLE)
            ->where('subject_uuid', $subject)
            ->where('purpose', $purpose->value)
            ->values(['lock_version' => new Fragment('lock_version + 1')])
            ->run();

        if ($affected !== 1) {
            throw new \RuntimeException('Could not acquire OTP budget lock.');
        }
    }

    private function resetExpiredBudget(
        UuidInterface $subjectId,
        OtpPurpose $purpose,
        DateTimeImmutable $now,
        OtpConfig $config,
    ): void {
        $cutoff = $now->modify(
            sprintf('-%d seconds', $config->aggregateWindowSeconds),
        );

        $this->database->update(self::BUDGET_TABLE)
            ->where('subject_uuid', $subjectId->toString())
            ->where('purpose', $purpose->value)
            ->where('window_started_at', '<=', $this->format($cutoff))
            ->values([
                'failures' => 0,
                'window_started_at' => $this->format($now),
            ])
            ->run();
    }

    /**
     * The caller holds the subject/purpose lock. Each failed proof moves one
     * reserved attempt from its challenge into the aggregate failure count.
     */
    private function unreservedAttempts(
        OtpChallenge $challenge,
        DateTimeImmutable $now,
        OtpConfig $config,
    ): int {
        $available = $config->aggregateFailureLimit
            - $this->failureCount($challenge->subjectId, $challenge->purpose);
        if ($available < 1) {
            return 0;
        }

        $rows = $this->database->select(['attempts', 'max_attempts'])->withDriver(
                $this->database->getDriver(DatabaseInterface::WRITE),
                $this->database->getPrefix(),
            )
            ->from(self::CHALLENGE_TABLE)
            ->where('subject_uuid', $challenge->subjectId->toString())
            ->where('purpose', $challenge->purpose->value)
            ->where('consumed_at', null)
            ->where('expires_at', '>', $this->format($now))
            ->where('attempts', '<', new Fragment('max_attempts'))
            // Each selected row reserves at least one attempt.
            ->limit($available)
            ->forUpdate()
            ->run()
            ->fetchAll();

        foreach ($rows as $row) {
            if (!is_array($row)) {
                throw new \UnexpectedValueException('OTP challenge row is invalid.');
            }
            $available -= self::intValue($row, 'max_attempts')
                - self::intValue($row, 'attempts');

            if ($available < 1) {
                return 0;
            }
        }

        return $available;
    }

    private function failureCount(
        UuidInterface $subjectId,
        OtpPurpose $purpose,
    ): int {
        $row = $this->database->select('failures')->withDriver(
                $this->database->getDriver(DatabaseInterface::WRITE),
                $this->database->getPrefix(),
            )
            ->from(self::BUDGET_TABLE)
            ->where('subject_uuid', $subjectId->toString())
            ->where('purpose', $purpose->value)
            ->forUpdate()
            ->run()
            ->fetch();

        if (!is_array($row)) {
            throw new \UnexpectedValueException('OTP failure budget row disappeared.');
        }

        return self::intValue($row, 'failures');
    }

    private function recordFailure(
        UuidInterface $subjectId,
        OtpPurpose $purpose,
    ): int {
        $this->database->update(self::BUDGET_TABLE)
            ->where('subject_uuid', $subjectId->toString())
            ->where('purpose', $purpose->value)
            ->values(['failures' => new Fragment('failures + 1')])
            ->run();

        return $this->failureCount($subjectId, $purpose);
    }

    private function now(): DateTimeImmutable
    {
        return $this->clock->now()->setTimezone(new DateTimeZone('UTC'));
    }

    private function format(DateTimeImmutable $date): string
    {
        return $date->setTimezone(new DateTimeZone('UTC'))
            ->format(self::DATE_FORMAT);
    }

    private function date(string $value): DateTimeImmutable
    {
        $timezone = new DateTimeZone('UTC');

        foreach (['!Y-m-d H:i:s.u', '!Y-m-d H:i:s'] as $format) {
            $date = DateTimeImmutable::createFromFormat(
                $format,
                $value,
                $timezone,
            );

            if ($date instanceof DateTimeImmutable && DateTimeImmutable::getLastErrors() === false) {
                return $date;
            }
        }

        throw new \UnexpectedValueException(
            'Persisted OTP timestamp is invalid.',
        );
    }

    private static function assertVerifier(string $verifier): void
    {
        if (preg_match('/\A[a-f0-9]{64}\z/D', $verifier) !== 1) {
            throw new \InvalidArgumentException(
                'OTP verifier must be a SHA-256 MAC.',
            );
        }
    }

    /** @param array<array-key, mixed> $row */
    private static function stringValue(array $row, string $key): string
    {
        $value = $row[$key] ?? null;

        if (!is_string($value) && !is_int($value)) {
            throw new \UnexpectedValueException(
                sprintf('Database column "%s" is invalid.', $key),
            );
        }

        return (string) $value;
    }

    /** @param array<array-key, mixed> $row */
    private static function intValue(array $row, string $key): int
    {
        $value = $row[$key] ?? null;

        if (!is_int($value) && !(is_string($value) && ctype_digit($value))) {
            throw new \UnexpectedValueException(
                sprintf('Database column "%s" must be an integer.', $key),
            );
        }

        return (int) $value;
    }
}
