<?php

declare(strict_types=1);

namespace Torv3\Http;

/**
 * Host-only session cookies with Secure, Path and expiry enforcement.
 *
 * This is intentionally smaller than a browser jar: a cookie set by one host
 * is never sent to another, and no persistence or public-suffix rules apply.
 */
final class CookieJar
{
    /**
     * @var array<string, array<string, array{value: string, secure: bool, path: string, expires: int|null}>>
     */
    private array $cookies = [];

    /**
     * @param string[] $setCookieHeaders
     */
    public function update(string $host, array $setCookieHeaders): void
    {
        $host = strtolower(trim($host));
        if ($host === '') {
            return;
        }

        foreach ($setCookieHeaders as $raw) {
            $parts = array_map('trim', explode(';', (string) $raw));
            $first = array_shift($parts);
            if ($first === null || !str_contains($first, '=')) {
                continue;
            }

            [$name, $value] = explode('=', $first, 2);
            $name = trim($name);
            if ($name === '' || preg_match('/[\x00-\x20\x7f;=,]/', $name) === 1) {
                continue;
            }
            $value = str_replace(["\r", "\n", "\0"], '', trim($value));

            $secure = false;
            $path = '/';
            $expires = null;

            foreach ($parts as $part) {
                $lower = strtolower($part);
                if ($lower === 'secure') {
                    $secure = true;
                    continue;
                }
                if (str_starts_with($lower, 'path=')) {
                    $candidate = trim(substr($part, 5));
                    if ($candidate !== '' && $candidate[0] === '/' && !str_contains($candidate, "\0")) {
                        $path = $candidate;
                    }
                    continue;
                }
                if (str_starts_with($lower, 'max-age=')) {
                    $seconds = trim(substr($part, 8));
                    if (preg_match('/^-?\d+$/', $seconds) === 1) {
                        $expires = time() + (int) $seconds;
                    }
                    continue;
                }
                if (str_starts_with($lower, 'expires=')) {
                    $parsed = strtotime(substr($part, 8));
                    if ($parsed !== false) {
                        $expires = $parsed;
                    }
                }
            }

            if ($expires !== null && $expires <= time()) {
                unset($this->cookies[$host][$name]);
                if (($this->cookies[$host] ?? []) === []) {
                    unset($this->cookies[$host]);
                }
                continue;
            }

            $this->cookies[$host][$name] = [
                'value' => $value,
                'secure' => $secure,
                'path' => $path,
                'expires' => $expires,
            ];
        }
    }

    /**
     * @param string $path Request path, including any query string.
     */
    public function headerFor(string $host, bool $https = false, string $path = '/'): string
    {
        $host = strtolower(trim($host));
        $jar = $this->cookies[$host] ?? [];
        if ($jar === []) {
            return '';
        }

        $path = explode('?', $path, 2)[0];
        if ($path === '') {
            $path = '/';
        }

        $pairs = [];
        foreach ($jar as $name => $cookie) {
            if ($cookie['expires'] !== null && $cookie['expires'] <= time()) {
                continue;
            }
            if ($cookie['secure'] && !$https) {
                continue;
            }
            if (!self::pathMatches($cookie['path'], $path)) {
                continue;
            }
            $pairs[] = $name . '=' . $cookie['value'];
        }

        return implode('; ', $pairs);
    }

    public function get(string $host, string $name): ?string
    {
        $cookie = $this->cookies[strtolower(trim($host))][$name] ?? null;
        if ($cookie === null || ($cookie['expires'] !== null && $cookie['expires'] <= time())) {
            return null;
        }

        return $cookie['value'];
    }

    public function clear(?string $host = null): void
    {
        if ($host === null) {
            $this->cookies = [];

            return;
        }

        unset($this->cookies[strtolower(trim($host))]);
    }

    public function count(): int
    {
        $count = 0;
        foreach ($this->cookies as $jar) {
            $count += count($jar);
        }

        return $count;
    }

    private static function pathMatches(string $cookiePath, string $requestPath): bool
    {
        if ($cookiePath === '/') {
            return true;
        }
        if ($requestPath === $cookiePath) {
            return true;
        }

        return str_starts_with($requestPath, rtrim($cookiePath, '/') . '/');
    }
}
