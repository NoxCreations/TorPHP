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
