<?php

declare(strict_types=1);

namespace Torv3\Http;

/**
 * Host-only session cookies.
 *
 * This is intentionally smaller than a browser jar: a cookie set by one host
 * is never sent to another, and no persistence or public-suffix rules apply.
 */
final class CookieJar
{
    /** @var array<string, array<string, string>> */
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

            $remove = false;
            foreach ($parts as $part) {
                $lower = strtolower($part);
                if ($lower === 'max-age=0' || str_starts_with($lower, 'max-age=-')) {
                    $remove = true;
                    break;
                }
                if (str_starts_with($lower, 'expires=')) {
                    $expires = strtotime(substr($part, 8));
                    if ($expires !== false && $expires <= time()) {
                        $remove = true;
                        break;
                    }
                }
            }

            if ($remove) {
                unset($this->cookies[$host][$name]);
                if (($this->cookies[$host] ?? []) === []) {
                    unset($this->cookies[$host]);
                }
                continue;
            }

            $this->cookies[$host][$name] = $value;
        }
    }

    public function headerFor(string $host): string
    {
        $jar = $this->cookies[strtolower(trim($host))] ?? [];
        if ($jar === []) {
            return '';
        }

        $pairs = [];
        foreach ($jar as $name => $value) {
            $pairs[] = $name . '=' . $value;
        }

        return implode('; ', $pairs);
    }

    public function get(string $host, string $name): ?string
    {
        return $this->cookies[strtolower(trim($host))][$name] ?? null;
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
}
