<?php

declare(strict_types=1);

namespace Torv3\Socks;

use Torv3\TorClient;
use Torv3\TorException;
use Torv3\TorStreamException;

/**
 * A small SOCKS5 front end (RFC 1928) over a Tor stream connector.
 *
 * Any SOCKS5 client can use these circuits. CONNECT is tunnelled through
 * TorClient::connect(); UDP ASSOCIATE is refused because Tor relays forward
 * TCP streams and hostname lookups only.
 *
 * PHP has no worker threads, so serveForever() handles one connection at a
 * time. Run several server processes behind a supervisor if you need
 * concurrency. handle() is public so tests can drive one connection on an
 * in-memory socket pair.
 */
final class Socks5Server
{
    private const METHOD_NO_AUTH = 0x00;
    private const METHOD_USERPASS = 0x02;
    private const METHOD_NONE_ACCEPTABLE = 0xFF;

    private const CMD_CONNECT = 0x01;
    private const CMD_UDP_ASSOCIATE = 0x03;

    private const ATYP_IPV4 = 0x01;
    private const ATYP_DOMAIN = 0x03;
    private const ATYP_IPV6 = 0x04;

    private const REPLY_SUCCEEDED = 0x00;
    private const REPLY_GENERAL_FAILURE = 0x01;
    private const REPLY_NOT_ALLOWED = 0x02;
    private const REPLY_NETWORK_UNREACHABLE = 0x03;
    private const REPLY_HOST_UNREACHABLE = 0x04;
    private const REPLY_CONNECTION_REFUSED = 0x05;
    private const REPLY_COMMAND_NOT_SUPPORTED = 0x07;
    private const REPLY_ADDRESS_NOT_SUPPORTED = 0x08;

    /**
     * RELAY_END reasons that another exit may still satisfy.
     */
    private const REASON_REPLIES = [
        2 => self::REPLY_HOST_UNREACHABLE,       // RESOLVEFAILED
        3 => self::REPLY_CONNECTION_REFUSED,     // CONNECTREFUSED
        4 => self::REPLY_NOT_ALLOWED,            // EXITPOLICY
        7 => self::REPLY_HOST_UNREACHABLE,       // TIMEOUT
        8 => self::REPLY_NETWORK_UNREACHABLE,    // NOROUTE
    ];

    /** @var TorClient|callable */
    private mixed $connector;

    private string $host;
    private int $port;
    private bool $allowClearnet;
    private float $timeout;

    /** @var resource|null */
    private $listener = null;

    /**
     * @param TorClient|callable $connector A client with connect(), or a
     *        callable receiving (string $host, int $port) and returning an
     *        object with sendAll(), recv() and close().
     */
    public function __construct(
        TorClient|callable $connector,
        string $host = '127.0.0.1',
        int $port = 9050,
        bool $allowClearnet = false,
        float $timeout = 45.0
    ) {
        if ($connector instanceof TorClient) {
            $this->connector = $connector;
        } elseif (is_callable($connector)) {
            $this->connector = $connector;
        } else {
            throw new TorException('SOCKS connector must be a TorClient or a callable');
        }

        $this->host = $host;
        $this->port = $port;
        $this->allowClearnet = $allowClearnet;
        $this->timeout = max(1.0, $timeout);
    }

    /**
     * Bind the TCP listener without accepting connections yet.
     *
     * @return array{0: string, 1: int}
     */
    public function bind(): array
    {
        if ($this->listener !== null) {
            $name = (string) stream_socket_get_name($this->listener, false);
            $port = (int) substr(strrchr($name, ':') ?: ':0', 1);
            $host = str_starts_with($name, '[')
                ? substr($name, 1, (int) strpos($name, ']') - 1)
                : substr($name, 0, (int) strrpos($name, ':'));

            return [$host, $port];
        }

        $errno = 0;
        $errstr = '';
        $listener = @stream_socket_server(
            'tcp://' . $this->host . ':' . $this->port,
            $errno,
            $errstr,
            STREAM_SERVER_BIND | STREAM_SERVER_LISTEN
        );
        if ($listener === false) {
            throw new TorException('Cannot bind SOCKS listener: ' . $errstr);
        }

        $this->listener = $listener;
        $name = (string) stream_socket_get_name($listener, false);
        $colon = strrpos($name, ':');
        if ($colon !== false) {
            $this->host = trim(substr($name, 0, $colon), '[]');
            $this->port = (int) substr($name, $colon + 1);
        }

        return [$this->host, $this->port];
    }

    /**
     * Accept and serve connections until close() is called.
     */
    public function serveForever(): void
    {
        [$host, $port] = $this->bind();

        while ($this->listener !== null) {
            $connection = @stream_socket_accept($this->listener, 1.0);
            if ($connection === false) {
                continue;
            }

            try {
                $this->handle($connection);
            } finally {
                @fclose($connection);
            }
        }
    }

    public function close(): void
    {
        if ($this->listener !== null) {
            @fclose($this->listener);
            $this->listener = null;
        }
    }

    public function __destruct()
    {
        $this->close();
    }

    /**
     * Serve one SOCKS5 client. The caller owns the connection and closes it.
     *
     * @param resource $connection
     */
    public function handle($connection): void
    {
        stream_set_timeout($connection, (int) max(1.0, $this->timeout));

        try {
            $this->handshake($connection);
            [$host, $port] = $this->readRequest($connection);

            if (!$this->allowClearnet && !str_ends_with(strtolower($host), '.onion')) {
                $this->sendReply($connection, self::REPLY_NOT_ALLOWED);
                return;
            }

            try {
                $stream = $this->openStream($host, $port);
            } catch (TorStreamException $e) {
                $this->sendReply(
                    $connection,
                    self::REASON_REPLIES[$e->getReason()] ?? self::REPLY_GENERAL_FAILURE
                );
                return;
            } catch (\Throwable) {
                $this->sendReply($connection, self::REPLY_GENERAL_FAILURE);
                return;
            }

            $this->sendReply($connection, self::REPLY_SUCCEEDED);

            try {
                $this->pump($connection, $stream);
            } finally {
                try {
                    $stream->close();
                } catch (\Throwable) {
                    // The circuit is already gone; nothing else to release.
                }
            }
        } catch (\Throwable) {
            // Malformed client input or a closed socket: drop the connection
            // without logging addresses or credentials.
        }
    }

    /**
     * @param resource $connection
     */
    private function handshake($connection): void
    {
        $header = $this->readExact($connection, 2);
        $version = ord($header[0]);
        $count = ord($header[1]);
        if ($version !== 0x05) {
            throw new TorException('Unsupported SOCKS version');
        }
        if ($count === 0) {
            throw new TorException('SOCKS greeting has no methods');
        }

        $methods = $this->readExact($connection, $count);
        $offered = array_fill_keys(array_values(unpack('C*', $methods)), true);

        if (isset($offered[self::METHOD_USERPASS])) {
            $this->writeAll($connection, chr(0x05) . chr(self::METHOD_USERPASS));
            $this->readCredentials($connection);
            return;
        }

        if (isset($offered[self::METHOD_NO_AUTH])) {
            $this->writeAll($connection, chr(0x05) . chr(self::METHOD_NO_AUTH));
            return;
        }

        $this->writeAll($connection, chr(0x05) . chr(self::METHOD_NONE_ACCEPTABLE));
        throw new TorException('No acceptable SOCKS authentication method');
    }

    /**
     * Accept any non-empty username; the password is read and discarded.
     *
     * @param resource $connection
     */
    private function readCredentials($connection): void
    {
        $versionAndLength = $this->readExact($connection, 2);
        if (ord($versionAndLength[0]) !== 0x01) {
            $this->writeAll($connection, "\x01\x01");
            throw new TorException('Unsupported username/password version');
        }

        $usernameLength = ord($versionAndLength[1]);
        $username = $usernameLength > 0 ? $this->readExact($connection, $usernameLength) : '';
        $passwordLength = ord($this->readExact($connection, 1));
        if ($passwordLength > 0) {
            $this->readExact($connection, $passwordLength);
        }

        if ($username === '') {
            $this->writeAll($connection, "\x01\x01");
            throw new TorException('Empty SOCKS username');
        }

        $this->writeAll($connection, "\x01\x00");
    }

    /**
     * @param resource $connection
     * @return array{0: string, 1: int}
     */
    private function readRequest($connection): array
    {
        $header = $this->readExact($connection, 4);
        if (ord($header[0]) !== 0x05) {
            throw new TorException('Unsupported SOCKS version');
        }

        $command = ord($header[1]);
        $atyp = ord($header[3]);

        if ($atyp === self::ATYP_IPV4) {
            $host = inet_ntop($this->readExact($connection, 4));
        } elseif ($atyp === self::ATYP_IPV6) {
            $host = inet_ntop($this->readExact($connection, 16));
        } elseif ($atyp === self::ATYP_DOMAIN) {
            $length = ord($this->readExact($connection, 1));
            if ($length === 0) {
                $this->sendReply($connection, self::REPLY_ADDRESS_NOT_SUPPORTED);
                throw new TorException('Empty SOCKS domain');
            }
            $host = $this->readExact($connection, $length);
        } else {
            $this->sendReply($connection, self::REPLY_ADDRESS_NOT_SUPPORTED);
            throw new TorException('Unsupported SOCKS address type');
        }

        $portBytes = $this->readExact($connection, 2);
        $port = unpack('n', $portBytes)[1];

        if ($command === self::CMD_UDP_ASSOCIATE) {
            $this->sendReply($connection, self::REPLY_COMMAND_NOT_SUPPORTED);
            throw new TorException('UDP ASSOCIATE is not supported over Tor');
        }
        if ($command !== self::CMD_CONNECT) {
            $this->sendReply($connection, self::REPLY_COMMAND_NOT_SUPPORTED);
            throw new TorException('Unsupported SOCKS command');
        }

        return [$host, $port];
    }

    /**
     * @return object{sendAll: callable, recv: callable, close: callable}
     */
    private function openStream(string $host, int $port): object
    {
        if ($this->connector instanceof TorClient) {
            return $this->connector->connect($host, $port, [
                'allowClearnet' => $this->allowClearnet,
                'timeout' => $this->timeout,
            ]);
        }

        $stream = ($this->connector)($host, $port);
        if (!is_object($stream)
            || !method_exists($stream, 'sendAll')
            || !method_exists($stream, 'recv')
            || !method_exists($stream, 'close')) {
            throw new TorException('SOCKS connector returned an invalid stream');
        }

        return $stream;
    }

    /**
     * Move bytes in both directions until either side closes.
     *
     * @param resource $connection
     * @param object{sendAll: callable, recv: callable, close: callable} $stream
     */
    private function pump($connection, object $stream): void
    {
        stream_set_blocking($connection, false);

        // No overall deadline: a SOCKS tunnel is allowed to stay idle. EOF on
        // either side, or a relay failure, ends it.
        while (true) {
            $read = [$connection];
            $write = null;
            $except = null;
            $ready = @stream_select($read, $write, $except, 0, 200000);

            if ($ready !== false && $ready > 0) {
                $data = @fread($connection, 65536);
                if ($data === false) {
                    break;
                }
                if ($data === '') {
                    if (feof($connection)) {
                        break;
                    }
                } else {
                    $stream->sendAll($data);
                }
            }

            try {
                $data = $stream->recv(0.2);
            } catch (TorStreamException $e) {
                // Reason 7 is a read timeout; keep the tunnel open. Reason 6
                // is DONE, a normal end of stream. Other reasons are relay
                // failures, and the SOCKS reply was already sent.
                if ($e->getReason() === 7) {
                    continue;
                }
                break;
            } catch (\Throwable) {
                break;
            }

            if ($data === '') {
                break;
            }

            try {
                $this->writeAll($connection, $data);
            } catch (TorException) {
                break;
            }
        }
    }

    /**
     * @param resource $connection
     */
    private function sendReply(
        $connection,
        int $reply,
        int $atyp = self::ATYP_IPV4,
        string $address = "\x00\x00\x00\x00",
        int $port = 0
    ): void {
        $this->writeAll(
            $connection,
            chr(0x05) . chr($reply) . "\x00" . chr($atyp) . $address . pack('n', $port)
        );
    }

    /**
     * @param resource $connection
     */
    private function readExact($connection, int $length): string
    {
        $data = '';

        while (strlen($data) < $length) {
            $chunk = @fread($connection, $length - strlen($data));
            if ($chunk === false) {
                throw new TorException('SOCKS client read failed');
            }
            if ($chunk === '') {
                if (feof($connection)) {
                    throw new TorException('SOCKS client closed the connection');
                }
                $meta = stream_get_meta_data($connection);
                if (!empty($meta['timed_out'])) {
                    throw new TorException('SOCKS client read timed out');
                }
                continue;
            }
            $data .= $chunk;
        }

        return $data;
    }

    /**
     * @param resource $connection
     */
    private function writeAll($connection, string $data): void
    {
        $offset = 0;
        $length = strlen($data);

        while ($offset < $length) {
            $written = @fwrite($connection, substr($data, $offset));
            if ($written === false) {
                throw new TorException('SOCKS client write failed');
            }
            if ($written === 0) {
                // A non-blocking client socket can be full. Wait briefly for
                // room instead of dropping a valid tunnel mid-transfer.
                $read = null;
                $write = [$connection];
                $except = null;
                if (@stream_select($read, $write, $except, 0, 200000) === false) {
                    throw new TorException('SOCKS client write failed');
                }
                continue;
            }
            $offset += $written;
        }
    }
}
