<?php

declare(strict_types=1);

namespace Torv3\Http;

/**
 * Redirect rules shared by every HTTP method.
 *
 * 301/302/303 switch a body-carrying request to a bodyless GET; 307/308
 * replay the method and body unchanged.
 */
final class RedirectPolicy
{
    public static function shouldFollow(int $status): bool
    {
        return in_array($status, [301, 302, 303, 307, 308], true);
    }

    public static function nextMethod(int $status, string $method): string
    {
        $method = strtoupper($method);
        if (in_array($status, [301, 302, 303], true)
            && $method !== 'GET'
            && $method !== 'HEAD') {
            return 'GET';
        }

        return $method;
    }

    /**
     * Remove credentials and Host when a redirect leaves the current origin.
     *
     * @param array<string, mixed> $headers
     * @return array<string, mixed>
     */
    public static function stripSensitiveHeaders(array $headers, string $fromUrl, string $toUrl): array
    {
        if (self::sameOrigin($fromUrl, $toUrl)) {
            return $headers;
        }

        $out = [];
        foreach ($headers as $name => $value) {
            if (in_array(strtolower((string) $name), [
                'authorization',
                'cookie',
                'proxy-authorization',
                'host',
            ], true)) {
                continue;
            }
            $out[$name] = $value;
        }

        return $out;
    }

    /**
     * Compare scheme, host and effective port, not the path or query.
     */
    public static function sameOrigin(string $first, string $second): bool
    {
        $a = self::origin($first);
        $b = self::origin($second);

        return $a !== null && $b !== null && $a === $b;
    }

    /**
     * @return array{scheme: string, host: string, port: int}|null
     */
    private static function origin(string $url): ?array
    {
        $parts = parse_url($url);
        if (!is_array($parts) || !isset($parts['scheme'], $parts['host'])) {
            return null;
        }

        $scheme = strtolower((string) $parts['scheme']);

        return [
            'scheme' => $scheme,
            'host' => strtolower((string) $parts['host']),
            'port' => (int) ($parts['port'] ?? ($scheme === 'https' ? 443 : 80)),
        ];
    }

    /**
     * @param array<string, mixed> $headers
     * @return array<string, mixed>
     */
    public static function withoutBodyHeaders(array $headers): array
    {
        $out = [];
        foreach ($headers as $name => $value) {
            if (in_array(strtolower((string) $name), ['content-type', 'content-length'], true)) {
                continue;
            }
            $out[$name] = $value;
        }

        return $out;
    }
}
