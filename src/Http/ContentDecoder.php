<?php

declare(strict_types=1);

namespace Torv3\Http;

use Torv3\TorException;

/**
 * Reverse Content-Encoding and decode a response body to text.
 */
final class ContentDecoder
{
    public static function decodeContent(string $body, ?string $contentEncoding): string
    {
        if ($contentEncoding === null || trim($contentEncoding) === '') {
            return $body;
        }

        $encodings = [];
        foreach (explode(',', $contentEncoding) as $encoding) {
            $encoding = strtolower(trim($encoding));
            if ($encoding !== '') {
                $encodings[] = $encoding;
            }
        }

        foreach (array_reverse($encodings) as $encoding) {
            if ($encoding === 'identity') {
                continue;
            }

            if ($encoding === 'gzip' || $encoding === 'x-gzip') {
                $decoded = @gzdecode($body);
                if ($decoded === false) {
                    throw new TorException('Invalid gzip response body');
                }
                $body = $decoded;
                continue;
            }

            if ($encoding === 'deflate') {
                $decoded = @gzuncompress($body);
                if ($decoded === false) {
                    $decoded = @gzinflate($body);
                }
                if ($decoded === false) {
                    throw new TorException('Invalid deflate response body');
                }
                $body = $decoded;
                continue;
            }

            throw new TorException('Unsupported Content-Encoding: ' . $encoding);
        }

        return $body;
    }

    public static function parseCharset(?string $contentType, string $body): string
    {
        if ($contentType !== null
            && preg_match('/charset\s*=\s*["\']?([A-Za-z0-9._:-]+)/i', $contentType, $match) === 1) {
            return strtolower($match[1]);
        }

        if (preg_match(
            '/<meta[^>]+charset\s*=\s*["\']?([A-Za-z0-9._:-]+)/i',
            substr($body, 0, 8192),
            $match
        ) === 1) {
            return strtolower($match[1]);
        }

        return 'utf-8';
    }

    /**
     * @return array{0: string, 1: string}
     */
    public static function decodeText(string $body, ?string $contentType): array
    {
        $charset = self::parseCharset($contentType, $body);
        if ($charset === 'utf-8' || $charset === 'utf8') {
            return [$body, $charset];
        }

        $text = false;
        try {
            if (function_exists('mb_convert_encoding')) {
                $text = @mb_convert_encoding($body, 'UTF-8', $charset);
            } elseif (function_exists('iconv')) {
                $text = @iconv($charset, 'UTF-8//IGNORE', $body);
            }
        } catch (\Throwable) {
            $text = false;
        }

        return [is_string($text) ? $text : $body, $charset];
    }
}
