<?php

declare(strict_types=1);

namespace Componenta\Auth\Otp;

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
            return JsonResponseBody::create($this->responses, 400, ['error' => 'invalid_identity']);
        }

        $challengeId = $this->uuids->generate();
        $response = JsonResponseBody::create($this->responses, 200, [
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
}
