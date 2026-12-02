<?php

declare(strict_types=1);

namespace Componenta\Auth\Otp;

use Componenta\Identity\UuidInterface;

interface OtpChallengeStoreInterface
{
    /**
     * Persists an unexpired challenge and atomically reserves its attempts
     * against the subject/purpose budget. A replacement may reuse unused
     * attempts from a superseded challenge with the same binding.
     *
     * @throws OtpIssueThrottledException If issuance is limited or no attempt is available.
     */
    public function issue(
        OtpChallenge $challenge,
        #[\SensitiveParameter]
        string $verifier,
        OtpConfig $config,
    ): void;

    /**
     * Serialize verification with issuance and the subject/purpose budget.
     * A recorded failure spends one attempt from this challenge's reservation.
     */
    public function verify(
        UuidInterface $challengeId,
        string $binding,
        #[\SensitiveParameter]
        string $verifier,
        OtpConfig $config,
    ): OtpVerification;

    /** Invalidates a proof while retaining the issuance history used by limits. */
    public function revoke(UuidInterface $challengeId): void;

    public function cleanup(int $limit = 1000): int;
}
