<?php

declare(strict_types=1);

/**
 * Offline checks for the HTTP request/body/cookie/decoding modules.
 *
 * Run: php tests/http_test.php
 */

require __DIR__ . '/../autoload.php';

use Torv3\Http\ContentDecoder;
use Torv3\Http\CookieJar;
use Torv3\Http\RequestBody;
use Torv3\Http\RequestBuilder;
use Torv3\TorException;

$passed = 0;
$failed = 0;

function check(string $name, bool $condition, string $detail = ''): void
{
    global $passed, $failed;

    if ($condition) {
        $passed++;
        echo "  PASS  {$name}\n";
    } else {
        $failed++;
        echo "  FAIL  {$name}" . ($detail !== '' ? " ({$detail})" : '') . "\n";
    }
}

function throws(callable $callback): bool
{
    try {
        $callback();
    } catch (TorException) {
        return true;
    }

    return false;
}

echo "HTTP request layer\n------------------\n";

/* RequestBody ------------------------------------------------------------ */

$json = RequestBody::encode(['a' => 1, 'b' => 'x/y'], null, null);
check('JSON is compact', $json['body'] === '{"a":1,"b":"x/y"}', $json['body']);
check('JSON content type', $json['contentType'] === 'application/json');
check('JSON cannot mix with form data', throws(static fn (): array => RequestBody::encode([], ['a' => 'b'], null)));
check('JSON cannot mix with files', throws(static fn (): array => RequestBody::encode([], null, ['f' => 'x'])));

$form = RequestBody::encode(null, ['a' => 'b c', 'n' => 2], null);
check('form is URL encoded', $form['body'] === 'a=b%20c&n=2', $form['body']);
check('form content type', $form['contentType'] === 'application/x-www-form-urlencoded');

$pairForm = RequestBody::encode(null, [['a', '1'], ['b', '2']], null);
check('form accepts a list of pairs', $pairForm['body'] === 'a=1&b=2', $pairForm['body']);

$raw = RequestBody::encode(null, "line\r\n", null);
check('raw string is unchanged', $raw['body'] === "line\r\n");
check('raw string is text/plain', $raw['contentType'] === 'text/plain; charset=utf-8');

$scalar = RequestBody::encode(null, 42, null);
check('scalar form value', $scalar['body'] === '42');
check('scalar uses form content type', $scalar['contentType'] === 'application/x-www-form-urlencoded');

$empty = RequestBody::encode(null, null, null);
check('empty body has no content type', $empty['body'] === '' && $empty['contentType'] === null);

$multipart = RequestBody::encode(
    null,
    ['job' => '7'],
    ['dump' => ['filename' => 'results.bin', 'data' => "A\0B", 'type' => 'application/octet-stream']]
);
check('multipart content type has a boundary', str_starts_with($multipart['contentType'], 'multipart/form-data; boundary='));
check('multipart carries the form field', str_contains($multipart['body'], 'name="job"') && str_contains($multipart['body'], "\r\n\r\n7\r\n"));
check('multipart carries the file name', str_contains($multipart['body'], 'filename="results.bin"'));
check('multipart carries binary bytes', str_contains($multipart['body'], "A\0B"));
check('multipart carries the file type', str_contains($multipart['body'], 'Content-Type: application/octet-stream'));

$pairFile = RequestBody::encode(null, null, ['f' => ['a.txt', 'hello', 'text/plain']]);
check('multipart accepts a short file tuple', str_contains($pairFile['body'], 'filename="a.txt"') && str_contains($pairFile['body'], 'hello'));

$handle = fopen('php://temp', 'r+');
fwrite($handle, 'streamed');
rewind($handle);
$streamBody = RequestBody::encode(null, null, ['f' => $handle]);
fclose($handle);
check('multipart reads a stream', str_contains($streamBody['body'], 'streamed'));

check('multipart rejects a CRLF field name', throws(static fn (): array => RequestBody::encode(
    null,
    ["bad\r\nX" => 'v'],
    []
)));
check('multipart rejects a CRLF filename', throws(static fn (): array => RequestBody::encode(
    null,
    null,
    ['f' => ['filename' => "x\r\nY", 'data' => 'v']]
)));

/* RequestBuilder --------------------------------------------------------- */

$post = RequestBuilder::build(
    'post',
    'example.com',
    80,
    '/submit',
    ['Content-Type' => 'application/json', 'X-Test' => 'yes'],
    '{}'
);
check('request line uses the uppercase method', str_starts_with($post, "POST /submit HTTP/1.0\r\n"));
check('Host omits port 80', str_contains($post, "\r\nHost: example.com\r\n"));
check('custom Content-Type is present once', substr_count(strtolower($post), 'content-type:') === 1);
check('custom Content-Type value is kept', str_contains($post, 'Content-Type: application/json'));
check('custom header is kept', str_contains($post, "X-Test: yes\r\n"));
check('Content-Length follows the body', str_contains($post, "Content-Length: 2\r\n") && str_ends_with($post, "\r\n\r\n{}"));
check('default User-Agent is TorPHP/1.1', str_contains($post, "User-Agent: TorPHP/1.1\r\n"));

$merged = RequestBuilder::build('GET', 'example.com', 80, '/', ['user-agent' => 'Custom'], '');
check('header merge is case-insensitive', substr_count(strtolower($merged), "user-agent:") === 1);
check('custom case and value win', str_contains($merged, "user-agent: Custom\r\n"));
check('GET without a body has no Content-Length', !str_contains(strtolower($merged), 'content-length:'));

$emptyPost = RequestBuilder::build('POST', 'example.com', 80, '/', [], '');
check('empty POST has Content-Length 0', str_contains($emptyPost, "Content-Length: 0\r\n"));

$port = RequestBuilder::build('GET', 'example.com', 8080, '/', [], '');
check('non-default port is in Host', str_contains($port, "Host: example.com:8080\r\n"));

$head = RequestBuilder::build('HEAD', 'example.com', 80, '/', [], 'ignored');
check('HEAD sends no body', str_ends_with($head, "\r\n\r\n") && !str_contains($head, 'ignored'));
check('HEAD has no Content-Length by default', !str_contains(strtolower($head), 'content-length:'));

$cookie = RequestBuilder::build('GET', 'a.onion', 80, '/', [], '', 'sid=abc');
check('Cookie header is added', str_contains($cookie, "Cookie: sid=abc\r\n"));
$customCookie = RequestBuilder::build('GET', 'a.onion', 80, '/', ['Cookie' => 'manual=1'], '', 'sid=abc');
check('custom Cookie suppresses the jar header', substr_count(strtolower($customCookie), 'cookie:') === 1 && !str_contains($customCookie, 'sid=abc'));

$defaultType = RequestBuilder::build('POST', 'example.com', 80, '/', [], 'raw');
check('body without a type gets a safe default', str_contains($defaultType, "Content-Type: application/octet-stream\r\n"));

$framing = RequestBuilder::build(
    'POST',
    'example.com',
    80,
    '/',
    ['Content-Length' => '999', 'Transfer-Encoding' => 'chunked', 'Trailer' => 'X'],
    'abc'
);
check('caller framing headers are removed', !str_contains(strtolower($framing), 'content-length: 999')
    && !str_contains(strtolower($framing), 'transfer-encoding')
    && !str_contains(strtolower($framing), 'trailer:'));
check('builder sets the real Content-Length', str_contains($framing, "Content-Length: 3\r\n"));

$framedGet = RequestBuilder::build('GET', 'example.com', 80, '/', ['Content-Length' => '10'], '');
check('GET has no caller framing headers', !str_contains(strtolower($framedGet), 'content-length'));

check('path CRLF is rejected', throws(static fn (): string => RequestBuilder::build('GET', 'example.com', 80, "/a\r\nX", [], '')));
check('header value CRLF is rejected', throws(static fn (): string => RequestBuilder::build('GET', 'example.com', 80, '/', ['X' => "a\r\nb"], '')));
check('invalid header name is rejected', throws(static fn (): string => RequestBuilder::build('GET', 'example.com', 80, '/', ['Bad Name' => 'x'], '')));
check('invalid method is rejected', throws(static fn (): string => RequestBuilder::build("GE\r\nT", 'example.com', 80, '/', [], '')));

/* CookieJar -------------------------------------------------------------- */

$jar = new CookieJar();
$jar->update('a.onion', ['sid=abc; Path=/; HttpOnly', 'theme=dark']);
$jar->update('b.onion', ['other=1']);
check('cookies are stored per host', $jar->headerFor('a.onion') === 'sid=abc; theme=dark');
check('another host is isolated', $jar->headerFor('b.onion') === 'other=1');
check('cookie lookup by name', $jar->get('a.onion', 'theme') === 'dark');
check('unknown host has no header', $jar->headerFor('c.onion') === '');
check('cookie count spans hosts', $jar->count() === 3);

$jar->update('a.onion', ['sid=gone; Max-Age=0']);
check('Max-Age=0 removes the cookie', $jar->get('a.onion', 'sid') === null);
check('remaining cookies stay', $jar->get('a.onion', 'theme') === 'dark');

$jar->update('b.onion', ['other=gone; Expires=Thu, 01 Jan 1970 00:00:00 GMT']);
check('1970 expiry removes the cookie', $jar->get('b.onion', 'other') === null);

$jar->clear('a.onion');
check('clear removes one host', $jar->headerFor('a.onion') === '');
$jar->clear();
check('clear removes every host', $jar->count() === 0);

$secureJar = new CookieJar();
$secureJar->update('secure.test', ['sid=secret; Secure; Path=/app', 'plain=1; Path=/app']);
check('Secure cookie is withheld over HTTP', $secureJar->headerFor('secure.test', false, '/app') === 'plain=1');
check('Secure cookie is sent over HTTPS', $secureJar->headerFor('secure.test', true, '/app') === 'sid=secret; plain=1');
check('Path scopes a cookie to its prefix', $secureJar->headerFor('secure.test', true, '/app/sub') === 'sid=secret; plain=1');
check('Path rejects another path', $secureJar->headerFor('secure.test', true, '/other') === '');
check('query does not change path matching', $secureJar->headerFor('secure.test', true, '/app?q=1') === 'sid=secret; plain=1');

/* ContentDecoder --------------------------------------------------------- */

$text = str_repeat('compress me ', 20);
check('gzip is decoded', ContentDecoder::decodeContent(gzencode($text), 'gzip') === $text);
check('x-gzip is decoded', ContentDecoder::decodeContent(gzencode($text), 'x-gzip') === $text);
check('zlib deflate is decoded', ContentDecoder::decodeContent(gzcompress($text), 'deflate') === $text);
check('raw deflate is decoded', ContentDecoder::decodeContent(gzdeflate($text), 'deflate') === $text);
check('identity is a no-op', ContentDecoder::decodeContent($text, 'identity') === $text);

$stacked = gzencode(gzcompress($text));
check('multiple encodings are reversed', ContentDecoder::decodeContent($stacked, 'deflate, gzip') === $text);
check('malformed gzip is rejected', throws(static fn (): string => ContentDecoder::decodeContent('not gzip', 'gzip')));
check('unknown encoding is rejected', throws(static fn (): string => ContentDecoder::decodeContent($text, 'br')));

$bomb = gzencode(str_repeat('x', 2_000_000));
check('decoded output is capped', throws(static fn (): string => ContentDecoder::decodeContent($bomb, 'gzip', 1024)));
check('decoded output under the cap is accepted', ContentDecoder::decodeContent(gzencode('small'), 'gzip', 1024) === 'small');

check('charset comes from Content-Type', ContentDecoder::parseCharset('text/html; charset=ISO-8859-1', '') === 'iso-8859-1');
check('charset falls back to a meta tag', ContentDecoder::parseCharset(null, '<meta charset="windows-1252">') === 'windows-1252');
check('charset defaults to UTF-8', ContentDecoder::parseCharset(null, '<html></html>') === 'utf-8');
[$decoded, $charset] = ContentDecoder::decodeText("h\xC3\xA9llo", 'text/plain; charset=utf-8');
check('UTF-8 text is returned as-is', $decoded === "h\xC3\xA9llo" && $charset === 'utf-8');

echo "\nPassed: {$passed}   Failed: {$failed}\n";
exit($failed === 0 ? 0 : 1);
