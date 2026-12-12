<?php

declare(strict_types=1);

/**
 * SOCKS5 protocol tests. They use an in-memory socket pair and a fake Tor
 * stream so no relay or network is needed.
 *
 * Run: php tests/socks_test.php
 */

require __DIR__ . '/../autoload.php';

use Torv3\Socks\Socks5Server;
use Torv3\TorStreamException;

$failures = 0;

function expect(string $name, bool $ok, string $detail = ''): void
{
    global $failures;
    if ($ok) {
        echo "  PASS  {$name}\n";
    } else {
        $failures++;
        echo "  FAIL  {$name}" . ($detail !== '' ? " ({$detail})" : '') . "\n";
    }
}

/**
 * A stand-in for Torv3\Stream\TorSocket.
 */
final class FakeTorStream
{
    public string $sent = '';
    public bool $closed = false;

    public function __construct(private string $reply = '')
    {
    }

    public function sendAll(string $data): void
    {
        $this->sent .= $data;
    }

    public function recv(float $timeout): string
    {
        $reply = $this->reply;
        $this->reply = '';

        return $reply;
    }

    public function close(): void
    {
        $this->closed = true;
    }
}

/**
 * Run one SOCKS exchange.
 *
 * @return array{0: string, 1: array<string, mixed>|null}
 */
function exchange(string $request, callable $connector, bool $allowClearnet = false): array
{
    $pair = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, 0);
    if ($pair === false) {
        throw new RuntimeException('Cannot create a socket pair');
    }
    [$client, $server] = $pair;

    fwrite($client, $request);
    $called = null;
    $wrapped = static function (string $host, int $port) use ($connector, &$called) {
        $called = ['host' => $host, 'port' => $port];

        return $connector($host, $port);
    };

    $socks = new Socks5Server($wrapped, '127.0.0.1', 0, $allowClearnet, 2.0);
    $socks->handle($server);

    // Close the server end first so the client read sees EOF instead of
    // blocking until the socket timeout.
    fclose($server);
    stream_set_blocking($client, true);
    $reply = stream_get_contents($client);
    fclose($client);

    return [$reply === false ? '' : $reply, $called];
}

/**
 * Build a SOCKS greeting and CONNECT request.
 */
function connectRequest(string $host, int $port, int $method = 0x00, int $command = 0x01): string
{
    $greeting = "\x05\x01" . chr($method);
    if ($method === 0x02) {
        $greeting .= "\x01\x04user\x04pass";
    }

    if (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
        $address = "\x01" . inet_pton($host);
    } elseif (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
        $address = "\x04" . inet_pton($host);
    } else {
        $address = "\x03" . chr(strlen($host)) . $host;
    }

    return $greeting . "\x05" . chr($command) . "\x00" . $address . pack('n', $port);
}

echo "SOCKS5 server\n-------------\n";

// 1. No-auth CONNECT to an onion succeeds and the connector sees the target.
$stream = new FakeTorStream();
[$reply, $called] = exchange(
    connectRequest('duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion', 80),
    static fn (string $host, int $port): FakeTorStream => $stream
);
expect('greeting selects no-auth', substr($reply, 0, 2) === "\x05\x00", bin2hex(substr($reply, 0, 2)));
expect('CONNECT success reply is 0.0.0.0:0', substr($reply, 2, 8) === "\x05\x00\x00\x01\x00\x00\x00\x00", bin2hex(substr($reply, 2, 8)));
expect('connector receives the onion host', ($called['host'] ?? null) === 'duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion');
expect('connector receives the port', ($called['port'] ?? null) === 80);
expect('stream is closed after the pump', $stream->closed);

// 2. Domain, IPv4 and IPv6 targets all reach the connector.
foreach ([
    ['example.onion', 443, "\x03\x0dexample.onion", false],
    ['127.0.0.1', 1234, "\x01\x7f\x00\x00\x01", true],
    ['::1', 8080, "\x04" . inet_pton('::1'), true],
] as [$host, $port, $encoded, $clearnet]) {
    $fake = new FakeTorStream();
    $request = "\x05\x01\x00" . "\x05\x01\x00" . $encoded . pack('n', $port);
    [$reply, $seen] = exchange($request, static fn (): FakeTorStream => $fake, $clearnet);
    expect(
        "CONNECT target {$host} is accepted",
        substr($reply, 2, 2) === "\x05\x00" && ($seen['port'] ?? null) === $port,
        bin2hex(substr($reply, 2, 2))
    );
}

// 3. Clearnet is refused unless explicitly allowed, without opening a stream.
$fake = new FakeTorStream();
[$reply, $called] = exchange(
    connectRequest('example.com', 80),
    static fn (): FakeTorStream => $fake
);
expect('clearnet CONNECT is refused', substr($reply, 2, 2) === "\x05\x02", bin2hex(substr($reply, 2, 2)));
expect('refused clearnet never calls the connector', $called === null);

// 4. With allowClearnet the same request succeeds.
$fake = new FakeTorStream();
[$reply, $called] = exchange(
    connectRequest('example.com', 80),
    static fn (): FakeTorStream => $fake,
    true
);
expect('allowed clearnet CONNECT succeeds', substr($reply, 2, 2) === "\x05\x00", bin2hex(substr($reply, 2, 2)));
expect('allowed clearnet calls the connector', ($called['host'] ?? null) === 'example.com');

// 5. UDP ASSOCIATE is refused with command-not-supported.
$fake = new FakeTorStream();
[$reply] = exchange(
    connectRequest('example.onion', 80, 0x00, 0x03),
    static fn (): FakeTorStream => $fake
);
expect('UDP ASSOCIATE is refused with 0x07', substr($reply, 2, 2) === "\x05\x07", bin2hex(substr($reply, 2, 2)));

// 6. Username/password is accepted and the password is not logged or needed.
$fake = new FakeTorStream();
[$reply, $called] = exchange(
    connectRequest('example.onion', 80, 0x02),
    static fn (): FakeTorStream => $fake
);
expect('user/pass greeting is selected', substr($reply, 0, 2) === "\x05\x02", bin2hex(substr($reply, 0, 2)));
expect('user/pass authentication succeeds', substr($reply, 2, 2) === "\x01\x00", bin2hex(substr($reply, 2, 2)));
expect('user/pass then CONNECT succeeds', substr($reply, 4, 2) === "\x05\x00", bin2hex(substr($reply, 4, 2)));

// 7. An empty username is rejected.
$fake = new FakeTorStream();
[$reply] = exchange(
    "\x05\x01\x02\x01\x00\x00",
    static fn (): FakeTorStream => $fake
);
expect('empty username is rejected', substr($reply, 2, 2) === "\x01\x01", bin2hex(substr($reply, 2, 2)));

// 8. Relay END reasons map to the SOCKS replies.
foreach ([3 => "\x05", 2 => "\x04", 4 => "\x02", 8 => "\x03", 7 => "\x04", 13 => "\x01"] as $reason => $expected) {
    $fake = new FakeTorStream();
    [$reply] = exchange(
        connectRequest('example.onion', 80),
        static function () use ($reason): FakeTorStream {
            throw new TorStreamException('relay refused', $reason);
        }
    );
    expect("RELAY_END reason {$reason} maps to " . bin2hex($expected), substr($reply, 2, 2) === "\x05" . $expected, bin2hex(substr($reply, 2, 2)));
}

// 9. Bad greeting version is dropped without a reply.
[$reply] = exchange("\x04\x01\x00", static fn (): FakeTorStream => new FakeTorStream());
expect('unsupported SOCKS version gets no reply', $reply === '');

// 10. Unsupported address type gets 0x08.
$request = "\x05\x01\x00\x05\x01\x00\x09";
[$reply] = exchange($request, static fn (): FakeTorStream => new FakeTorStream());
expect('unsupported address type gets 0x08', substr($reply, 2, 2) === "\x05\x08", bin2hex(substr($reply, 2, 2)));

echo $failures === 0 ? "\nAll SOCKS checks passed.\n" : "\n{$failures} SOCKS check(s) failed.\n";
exit($failures === 0 ? 0 : 1);
