<?php

declare(strict_types=1);

namespace Componenta\Auth\Otp;

use Componenta\Auth\Http\CredentialResponseHeaders;
use Componenta\Auth\Http\JsonResponseBody;
use Componenta\Auth\Session\Http\PreAuthenticationGrantPublisher;
use Componenta\Auth\Session\Http\PreAuthenticationRequestDispatcher;
use Componenta\Auth\Session\PreAuthenticationManagerInterface;
use Componenta\Identity\Identifier;
use Componenta\Identity\UuidFactoryInterface;
use Componenta\Identity\UuidInterface;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

final readonly class OtpLoginRequestHandler implements RequestHandlerInterface
{
    private PreAuthenticationRequestDispatcher $dispatcher;

    public function __construct(
        PreAuthenticationManagerInterface $preAuthentication,
        PreAuthenticationGrantPublisher $publisher,
        private OtpRequestQueueInterface $queue,
        private UuidFactoryInterface $uuids,
        private ResponseFactoryInterface $responses,
        private OtpPurpose $purpose = new OtpPurpose('authentication'),
        private OtpChannel $channel = new OtpChannel('email'),
        private string $identityField = 'identity',
        private int $preAuthenticationTtlSeconds = 600,
    ) {
        $this->dispatcher = new PreAuthenticationRequestDispatcher($preAuthentication, $publisher, $responses);
    }

    #[\Override]
    public function handle(
        #[\SensitiveParameter]
        ServerRequestInterface $request,
    ): ResponseInterface {
        $body = $request->getParsedBody();
        $identity = is_array($body)
            ? ($body[$this->identityField] ?? null)
            : null;

        if (!is_string($identity) || !Identifier::isValid($identity)) {
            return $this->json(400, ['error' => 'invalid_identity']);
        }

        $challengeId = $this->uuids->generate();
        $response = $this->json(200, [
            'challenge_id' => $challengeId->toString(),
            'message' => 'If the account exists, a code has been sent.',
        ]);

        return $this->dispatcher->dispatch(
            $response,
            $this->preAuthenticationTtlSeconds,
            function (UuidInterface $transactionId) use ($challengeId, $identity): void {
                $this->queue->enqueue(new OtpRequest(
                    challengeId: $challengeId,
                    identity: $identity,
                    purpose: $this->purpose,
                    channel: $this->channel,
                    binding: $transactionId->toString(),
                ));
            },
        );
    }

    /** @param array<string, mixed> $payload */
    private function json(int $status, array $payload): ResponseInterface
    {
        $response = $this->responses->createResponse($status);
        JsonResponseBody::write($response, $payload);

        return CredentialResponseHeaders::applyJson($response);
    }
}
