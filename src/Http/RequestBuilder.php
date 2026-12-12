<?php

declare(strict_types=1);

namespace Torv3\Http;

use Torv3\TorException;

/**
 * Build an HTTP/1.0 request with validated method, path and headers.
 */
final class RequestBuilder
{
    /**
     * @param array<string, string|string[]|int|float|bool> $headers
     */
    public static function build(
        string $method,
        string $host,
        int $port,
        string $path,
        array $headers,
        string $body,
        ?string $cookieHeader = null
    ): string {
        $method = strtoupper(trim($method));
        if (preg_match('/^[A-Z][A-Z0-9!#$%&\'*+.^_`|~-]*$/', $method) !== 1) {
            throw new TorException('Invalid HTTP method');
        }

        $host = trim($host);
        if ($host === '' || preg_match('/[\x00-\x20\x7f\/]/', $host) === 1) {
            throw new TorException('Invalid HTTP host');
        }
        if ($port < 1 || $port > 65535) {
            throw new TorException('Invalid HTTP port');
        }

        if ($path === '') {
            $path = '/';
        } elseif ($path[0] !== '/') {
            $path = '/' . $path;
        }
        if (preg_match('/[\x00-\x1f\x7f]/', $path) === 1) {
            throw new TorException('Invalid control characters in the HTTP path');
        }

        $hostPart = $host;
        $bareHost = trim($host, '[]');
        if (str_contains($bareHost, ':')
            && filter_var($bareHost, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false
            && $host[0] !== '[') {
            $hostPart = '[' . $bareHost . ']';
        }
        $authority = $hostPart . ($port === 80 ? '' : ':' . $port);

        $out = [
            ['Host', $authority],
            ['User-Agent', 'TorPHP/1.1'],
            ['Accept', 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'],
            ['Accept-Encoding', 'gzip, deflate'],
            ['Connection', 'close'],
        ];

        $hasCookie = false;
        foreach ($headers as $name => $value) {
            if (!is_string($name) || preg_match('/^[!#$%&\'*+\-.^_`|~0-9A-Za-z]+$/', $name) !== 1) {
                throw new TorException('Invalid HTTP header name');
            }

            // Framing belongs to this builder. Accepting a caller-supplied
            // length or transfer coding could emit a body that disagree with
            // the headers.
            if (in_array(strtolower($name), ['content-length', 'transfer-encoding', 'trailer'], true)) {
                continue;
            }
            $combined = self::headerValue($value);
            if (strcasecmp($name, 'cookie') === 0) {
                $hasCookie = true;
            }

            $replaced = false;
            foreach ($out as $index => [$existing]) {
                if (strcasecmp($existing, $name) === 0) {
                    $out[$index] = [$name, $combined];
                    $replaced = true;
                    break;
                }
            }
            if (!$replaced) {
                $out[] = [$name, $combined];
            }
        }

        if ($cookieHeader !== null && $cookieHeader !== '' && !$hasCookie) {
            self::assertValue($cookieHeader, 'Cookie header');
            $out[] = ['Cookie', $cookieHeader];
        }

        $hasContentType = false;
        foreach ($out as [$name]) {
            if (strcasecmp($name, 'Content-Type') === 0) {
                $hasContentType = true;
                break;
            }
        }

        if ($method === 'HEAD') {
            $body = '';
        }

        if ($body !== '') {
            if (!$hasContentType) {
                $out[] = ['Content-Type', 'application/octet-stream'];
            }
        }

        $needsLength = $body !== '' || ($method !== 'GET' && $method !== 'HEAD');
        if ($needsLength) {
            $out = array_values(array_filter(
                $out,
                static fn (array $header): bool => strcasecmp($header[0], 'Content-Length') !== 0
            ));
            $out[] = ['Content-Length', (string) strlen($body)];
        }

        $request = $method . ' ' . $path . " HTTP/1.0\r\n";
        foreach ($out as [$name, $value]) {
            self::assertValue($value, 'HTTP header value');
            $request .= $name . ': ' . $value . "\r\n";
        }
        $request .= "\r\n";

        return $method === 'HEAD' ? $request : $request . $body;
    }

    /**
     * @param string|string[]|int|float|bool $value
     */
    private static function headerValue(mixed $value): string
    {
        if (is_array($value)) {
            $parts = [];
            foreach ($value as $part) {
                if (!is_scalar($part) && !$part instanceof \Stringable) {
                    throw new TorException('HTTP header values must be scalar');
                }
                $parts[] = (string) $part;
            }

            return implode(', ', $parts);
        }

        if (!is_scalar($value) && !$value instanceof \Stringable) {
            throw new TorException('HTTP header values must be scalar');
        }

        return (string) $value;
    }

    private static function assertValue(string $value, string $label): void
    {
        if (str_contains($value, "\r") || str_contains($value, "\n") || str_contains($value, "\0")) {
            throw new TorException($label . ' cannot contain CR, LF or NUL');
        }
    }
}
