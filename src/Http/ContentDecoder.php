<?php

declare(strict_types=1);

namespace Torv3\Http;

use Torv3\TorException;

/**
 * Reverse Content-Encoding and decode a response body to text.
 */
final class ContentDecoder
{
    /**
     * @param int|null $maxBytes Maximum decoded bytes, or null for no cap.
     */
    public static function decodeContent(string $body, ?string $contentEncoding, ?int $maxBytes = null): string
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
                $body = self::inflateLimited($body, ZLIB_ENCODING_GZIP, $maxBytes, 'gzip');
                continue;
            }

            if ($encoding === 'deflate') {
                try {
                    $body = self::inflateLimited($body, ZLIB_ENCODING_DEFLATE, $maxBytes, 'deflate');
                } catch (TorException $zlibError) {
                    // A size cap must not be bypassed by retrying the same data
                    // with the raw-deflate decoder.
                    if (str_contains($zlibError->getMessage(), 'exceeds')) {
                        throw $zlibError;
                    }
                    // RFC 9110 permits raw deflate as well as the zlib wrapper.
                    try {
                        $body = self::inflateLimited($body, ZLIB_ENCODING_RAW, $maxBytes, 'deflate');
                    } catch (TorException) {
                        throw $zlibError;
                    }
                }
                continue;
            }

            throw new TorException('Unsupported Content-Encoding: ' . $encoding);
        }

        return $body;
    }

    /**
     * Inflate in small chunks so a compression bomb cannot allocate an
     * unbounded output buffer before the byte cap is checked.
     */
    private static function inflateLimited(string $data, int $encoding, ?int $maxBytes, string $label): string
    {
        $context = @inflate_init($encoding);
        if ($context === false) {
            throw new TorException('Invalid ' . $label . ' response body');
        }

        $output = '';
        $length = strlen($data);
        for ($offset = 0; $offset < $length; $offset += 1024) {
            $part = @inflate_add($context, substr($data, $offset, 1024), ZLIB_SYNC_FLUSH);
            if ($part === false) {
                throw new TorException('Invalid ' . $label . ' response body');
            }
            $output .= $part;
            if ($maxBytes !== null && strlen($output) > $maxBytes) {
                throw new TorException('Decoded response exceeds the ' . $maxBytes . '-byte limit');
            }
        }

        $part = @inflate_add($context, '', ZLIB_FINISH);
        if ($part === false) {
            throw new TorException('Invalid ' . $label . ' response body');
        }
        $output .= $part;

        if ($maxBytes !== null && strlen($output) > $maxBytes) {
            throw new TorException('Decoded response exceeds the ' . $maxBytes . '-byte limit');
        }

        return $output;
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
