<?php

declare(strict_types=1);

/**
 * Drive TorClient::httpExchange over a loopback relay using real relay-cell
 * crypto. This covers Content-Length, chunked, HEAD and truncation handling
 * without a network or a directory.
 *
 * Run: php tests/http_exchange_test.php
 */

require __DIR__ . '/../autoload.php';

use Torv3\Cell\Cell;
use Torv3\Cell\Commands;
use Torv3\Cell\RelayCell;
use Torv3\Circuit\Circuit;
use Torv3\Circuit\CircuitLayer;
use Torv3\Directory\RelayInfo;
use Torv3\Http\CookieJar;
use Torv3\Link\LinkSession;
use Torv3\TorClient;
use Torv3\TorException;

$passed = 0;
$failed = 0;

function check(string $name, bool $ok, string $detail = ''): void
{
    global $passed, $failed;
    if ($ok) {
        $passed++;
        echo "  PASS  {$name}\n";
    } else {
        $failed++;
        echo "  FAIL  {$name}" . ($detail !== '' ? " ({$detail})" : '') . "\n";
    }
}

/**
 * @return array{0: resource, 1: resource}
 */
function tcpPair(): array
{
    $server = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
    if ($server === false) {
        throw new RuntimeException('Cannot open loopback listener: ' . $errstr);
    }
    $name = (string) stream_socket_get_name($server, false);
    $client = stream_socket_client('tcp://' . $name, $e2, $m2, 2.0);
    $peer = stream_socket_accept($server, 2.0);
    if ($client === false || $peer === false) {
        throw new RuntimeException('Cannot establish loopback connection');
    }

    return [$client, $peer];
}

/**
 * @param resource $stream
 */
function linkFor($stream): LinkSession
{
    $rc = new ReflectionClass(LinkSession::class);
    $link = $rc->newInstanceWithoutConstructor();
    foreach (['stream' => $stream, 'circIdWidth' => 4, 'linkVersion' => 4,
        'peerAddress' => '127.0.0.1', 'peerPort' => 9001] as $name => $value) {
        $rc->getProperty($name)->setValue($link, $value);
    }

    return $link;
}

/**
 * @param CircuitLayer[] $layers
 * @param RelayInfo[] $hops
 */
function circuitFor(LinkSession $link, int $circId, array $layers, array $hops): Circuit
{
    $rc = new ReflectionClass(Circuit::class);
    $circuit = $rc->newInstanceWithoutConstructor();
    foreach ([
        'link' => $link,
        'circuitId' => $circId,
        'layers' => $layers,
        'hops' => $hops,
        'packageWindow' => [0 => 1000],
        'streamPackageWindow' => [1 => 1000],
        'sentDataDigests' => [],
        'sentStreamDigests' => [],
    ] as $name => $value) {
        $rc->getProperty($name)->setValue($circuit, $value);
    }

    return $circuit;
}

function makeHop(): RelayInfo
{
    return new RelayInfo(
        'mock',
        str_repeat('A', 40),
        random_bytes(20),
        '127.0.0.1',
        9001,
        0,
        ['Fast', 'Running'],
        random_bytes(32),
        random_bytes(32)
    );
}

/**
 * @return array{0: CircuitLayer, 1: CircuitLayer}
 */
function mockPair(): array
{
    $df = random_bytes(20);
    $db = random_bytes(20);
    $kf = random_bytes(16);
    $kb = random_bytes(16);

    return [
        new CircuitLayer($df, $db, $kf, $kb, 'sha1'),
        new CircuitLayer($db, $df, $kb, $kb, 'sha1'),
    ];
}

function relayWire(CircuitLayer $peer, int $circId, int $command, string $data, int $streamId): string
{
    $payload = $peer->setDigest(RelayCell::build($command, $streamId, $data));
    $payload = $peer->encrypt($payload);

    return Cell::fixed($circId, Commands::RELAY, $payload)->encode(4);
}

/**
 * @param resource $peer
 */
function feed($peer, CircuitLayer $layer, int $circId, string $data, int $streamId = 1, bool $end = false): void
{
    foreach (str_split($data, 300) as $chunk) {
        if ($chunk === '') {
            continue;
        }
        fwrite($peer, relayWire($layer, $circId, Commands::RELAY_DATA, $chunk, $streamId));
    }
    if ($end) {
        fwrite($peer, relayWire($layer, $circId, Commands::RELAY_END, chr(6), $streamId));
    }
}

function torClient(): TorClient
{
    $rc = new ReflectionClass(TorClient::class);
    $client = $rc->newInstanceWithoutConstructor();
    $rc->getProperty('cookies')->setValue($client, new CookieJar());
    $rc->getProperty('useCookies')->setValue($client, true);

    return $client;
}

/**
 * @return array{status: int, headers: array<string, string[]>, body: string}
 */
function exchange(
    TorClient $client,
    Circuit $circuit,
    string $method = 'GET',
    int $maxBytes = 1048576
): array {
    $methodRef = new ReflectionMethod(TorClient::class, 'httpExchange');
    $methodRef->setAccessible(true);

    return $methodRef->invoke(
        $client,
        $circuit,
        1,
        'example.com',
        80,
        '/',
        1.0,
        $maxBytes,
        false,
        $method,
        '',
        [],
        true
    );
}

/**
 * @return array{0: TorClient, 1: Circuit, 2: resource, 3: CircuitLayer, 4: int}
 */
function scenario(): array
{
    [$clientStream, $peer] = tcpPair();
    [$clientLayer, $peerLayer] = mockPair();
    $circId = random_int(0x80000000, 0x8FFFFFFF);

    return [
        torClient(),
        circuitFor(linkFor($clientStream), $circId, [$clientLayer], [makeHop()]),
        $peer,
        $peerLayer,
        $circId,
    ];
}

echo "HTTP exchange framing\n---------------------\n";

[$client, $circuit, $peer, $layer, $circId] = scenario();
feed($peer, $layer, $circId, "HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nhello");
$response = exchange($client, $circuit);
check('Content-Length body is returned', $response['status'] === 200 && $response['body'] === 'hello');

[$client, $circuit, $peer, $layer, $circId] = scenario();
feed($peer, $layer, $circId, "HTTP/1.0 200 OK\r\nContent-Length: 10\r\n\r\nshort", 1, true);
$truncated = false;
try {
    exchange($client, $circuit);
} catch (TorException $e) {
    $truncated = str_contains($e->getMessage(), 'Truncated');
}
check('short Content-Length body is rejected', $truncated);

[$client, $circuit, $peer, $layer, $circId] = scenario();
feed($peer, $layer, $circId, "HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n");
$chunked = exchange($client, $circuit);
check('complete chunked body is returned', $chunked['body'] === 'hello');

[$client, $circuit, $peer, $layer, $circId] = scenario();
feed($peer, $layer, $circId, "HTTP/1.0 200 OK\r\nContent-Length: 999\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n");
$bothFraming = exchange($client, $circuit);
check('chunked framing overrides Content-Length', $bothFraming['body'] === 'hello');

[$client, $circuit, $peer, $layer, $circId] = scenario();
feed($peer, $layer, $circId, "HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n", 1, true);
$truncatedChunked = false;
try {
    exchange($client, $circuit);
} catch (TorException $e) {
    $truncatedChunked = str_contains($e->getMessage(), 'Truncated');
}
check('unterminated chunked body is rejected', $truncatedChunked);

[$client, $circuit, $peer, $layer, $circId] = scenario();
feed($peer, $layer, $circId, "HTTP/1.0 200 OK\r\nContent-Length: 100\r\n\r\n");
$head = exchange($client, $circuit, 'HEAD');
check('HEAD stops after the headers', $head['status'] === 200 && $head['body'] === '');

[$client, $circuit, $peer, $layer, $circId] = scenario();
feed($peer, $layer, $circId, "HTTP/1.0 200 OK\r\n\r\nclose-delimited", 1, true);
$closeDelimited = exchange($client, $circuit);
check('close-delimited body ends at RELAY_END DONE', $closeDelimited['body'] === 'close-delimited');

echo "\nPassed: {$passed}   Failed: {$failed}\n";
exit($failed === 0 ? 0 : 1);
