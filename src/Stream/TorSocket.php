<?php

declare(strict_types=1);

namespace Torv3\Stream;

use Torv3\Circuit\Circuit;
use Torv3\TorException;
use Torv3\TorStreamException;

/**
 * A TCP byte stream carried by one stream on one Tor circuit.
 *
 * recv() matches socket semantics: it returns '' at end of stream and throws
 * TorStreamException with reason 7 when the timeout expires.
 */
final class TorSocket
{
    public const REASON_DONE = 6;
    public const REASON_TIMEOUT = 7;

    private bool $closed = false;

    /** @var callable|null */
    private $onClose;

    public function __construct(
        private Circuit $circuit,
        private int $streamId,
        private string $host,
        private int $port,
        private ?float $timeout = null,
        ?callable $onClose = null
    ) {
        $this->onClose = $onClose;
    }

    public function endpoint(): string
    {
        $host = str_contains($this->host, ':') && $this->host[0] !== '['
            ? '[' . $this->host . ']'
            : $this->host;

        return $host . ':' . $this->port;
    }

    public function circuit(): Circuit
    {
        return $this->circuit;
    }

    public function streamId(): int
    {
        return $this->streamId;
    }

    public function setTimeout(?float $timeout): void
    {
        $this->timeout = $timeout;
    }

    public function getTimeout(): ?float
    {
        return $this->timeout;
    }

    public function isClosed(): bool
    {
        return $this->closed;
    }

    public function sendAll(string $data): void
    {
        if ($this->closed) {
            throw new TorStreamException('Socket is closed');
        }
        if ($data === '') {
            return;
        }

        $this->circuit->sendData($this->streamId, $data);
    }

    public function send(string $data): int
    {
        $this->sendAll($data);

        return strlen($data);
    }

    public function recv(int $bufsize = 65536): string
    {
        if ($this->closed) {
            throw new TorStreamException('Socket is closed');
        }
        if ($bufsize <= 0) {
            throw new TorException('bufsize must be positive');
        }

        $timeout = $this->timeout ?? 30.0;
        $deadline = microtime(true) + max(0.0, $timeout);

        while (true) {
            $remaining = $deadline - microtime(true);
            if ($remaining <= 0.0) {
                throw new TorStreamException('Timed out reading from ' . $this->endpoint(), self::REASON_TIMEOUT);
            }

            try {
                $chunk = $this->circuit->readStreamDataIfAvailable(
                    $this->streamId,
                    min($remaining, 0.25)
                );
            } catch (TorStreamException $e) {
                if ($e->getReason() === self::REASON_DONE) {
                    return '';
                }
                throw $e;
            }

            if ($chunk !== null && $chunk !== '') {
                return substr($chunk, 0, $bufsize);
            }
        }
    }

    /**
     * Read until the peer closes the stream, optionally capped by $limit.
     */
    public function recvAll(?int $limit = null): string
    {
        $data = '';

        while (true) {
            try {
                $chunk = $this->recv();
            } catch (TorStreamException $e) {
                // An exit may report a timeout instead of DONE after a peer
                // that already sent its data keeps the connection open.
                if ($e->getReason() === self::REASON_TIMEOUT && $data !== '') {
                    return $data;
                }
                throw $e;
            }

            if ($chunk === '') {
                return $data;
            }

            $data .= $chunk;
            if ($limit !== null && strlen($data) >= $limit) {
                return substr($data, 0, $limit);
            }
        }
    }

    public function close(): void
    {
        if ($this->closed) {
            return;
        }
        $this->closed = true;

        try {
            $this->circuit->closeStream($this->streamId);
        } catch (TorException) {
            // The circuit or stream is already gone.
        }

        if ($this->onClose !== null) {
            ($this->onClose)();
        } else {
            $this->circuit->close();
        }
    }

    public function __destruct()
    {
        $this->close();
    }
}
