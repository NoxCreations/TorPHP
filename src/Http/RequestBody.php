<?php

declare(strict_types=1);

namespace Torv3\Http;

use Torv3\TorException;

/**
 * Encode JSON, form, raw and multipart request bodies.
 *
 * The encoder is deliberately independent of the Tor transport so it can be
 * exercised without a network or a circuit.
 */
final class RequestBody
{
    /**
     * @param mixed      $json  Value to send as JSON, or null for no JSON body.
     * @param mixed      $data  Raw bytes, a scalar, a mapping, or a list of pairs.
     * @param array|null $files File fields for a multipart body.
     * @return array{body: string, contentType: string|null}
     */
    public static function encode(mixed $json, mixed $data, ?array $files): array
    {
        if ($json !== null && ($data !== null || $files !== null)) {
            throw new TorException('json cannot be combined with data or files');
        }

        if ($json !== null) {
            $encoded = json_encode($json, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
            if ($encoded === false) {
                throw new TorException('Could not encode JSON body: ' . json_last_error_msg());
            }

            return ['body' => $encoded, 'contentType' => 'application/json'];
        }

        if ($files !== null) {
            return self::multipart($data, $files);
        }

        if ($data === null) {
            return ['body' => '', 'contentType' => null];
        }

        if (is_string($data)) {
            return ['body' => $data, 'contentType' => 'text/plain; charset=utf-8'];
        }

        if (is_array($data)) {
            return [
                'body' => self::form($data),
                'contentType' => 'application/x-www-form-urlencoded',
            ];
        }

        if (is_scalar($data) || $data instanceof \Stringable) {
            return [
                'body' => self::stringify($data),
                'contentType' => 'application/x-www-form-urlencoded',
            ];
        }

        throw new TorException('Request data must be a string, scalar, or array of fields');
    }

    /**
     * @param array<mixed> $fields
     */
    private static function form(array $fields): string
    {
        $encoded = [];
        foreach (self::pairs($fields) as [$name, $value]) {
            $encoded[] = rawurlencode($name) . '=' . rawurlencode($value);
        }

        return implode('&', $encoded);
    }

    /**
     * @param array<mixed> $files
     * @return array{body: string, contentType: string}
     */
    private static function multipart(mixed $data, array $files): array
    {
        $fields = $data === null ? [] : self::pairs($data);
        $boundary = 'torv3-' . bin2hex(random_bytes(16));
        $body = '';

        foreach ($fields as [$name, $value]) {
            self::assertPart($name);
            $body .= '--' . $boundary . "\r\n"
                . 'Content-Disposition: form-data; name="' . self::quote($name) . "\"\r\n\r\n"
                . $value . "\r\n";
        }

        foreach ($files as $field => $value) {
            $name = (string) $field;
            self::assertPart($name);
            [$filename, $payload, $type] = self::filePart($name, $value);
            self::assertPart($filename);
            self::assertPart($type);

            $body .= '--' . $boundary . "\r\n"
                . 'Content-Disposition: form-data; name="' . self::quote($name) . '"; '
                . 'filename="' . self::quote($filename) . "\"\r\n"
                . 'Content-Type: ' . $type . "\r\n\r\n"
                . $payload . "\r\n";
        }

        $body .= '--' . $boundary . "--\r\n";

        return [
            'body' => $body,
            'contentType' => 'multipart/form-data; boundary=' . $boundary,
        ];
    }

    /**
     * @param array<mixed> $data
     * @return list<array{0: string, 1: string}>
     */
    private static function pairs(mixed $data): array
    {
        if (!is_array($data)) {
            throw new TorException('Multipart form fields must be an array');
        }

        $pairs = [];
        if (array_is_list($data)) {
            foreach ($data as $pair) {
                if (!is_array($pair)) {
                    throw new TorException('Form fields must be a mapping or a list of (name, value) pairs');
                }
                $values = array_values($pair);
                if (count($values) !== 2) {
                    throw new TorException('Form fields must be a mapping or a list of (name, value) pairs');
                }
                $pairs[] = [(string) $values[0], self::stringify($values[1])];
            }

            return $pairs;
        }

        foreach ($data as $name => $value) {
            $pairs[] = [(string) $name, self::stringify($value)];
        }

        return $pairs;
    }

    /**
     * @return array{0: string, 1: string, 2: string}
     */
    private static function filePart(string $name, mixed $value): array
    {
        $filename = $name;
        $type = 'application/octet-stream';
        $payload = null;

        if (is_resource($value)) {
            $payload = self::readResource($value);
            $filename = self::resourceName($value, $name);
        } elseif (is_array($value)) {
            if (array_key_exists('data', $value)) {
                $payload = $value['data'];
                $filename = (string) ($value['filename'] ?? $name);
                $type = (string) ($value['type'] ?? $type);
            } elseif (array_is_list($value) && (count($value) === 2 || count($value) === 3)) {
                $filename = (string) $value[0];
                $payload = $value[1];
                if (count($value) === 3) {
                    $type = (string) $value[2];
                }
            } else {
                throw new TorException(
                    'File field ' . $name . ' must be bytes, a filename/data array, or a resource'
                );
            }

            if (is_resource($payload)) {
                $payload = self::readResource($payload);
            }
        } else {
            $payload = $value;
        }

        if (!is_string($payload) && !is_scalar($payload) && !$payload instanceof \Stringable) {
            throw new TorException('File field ' . $name . ' has no usable content');
        }

        return [basename(str_replace('\\', '/', $filename)), self::stringify($payload), $type];
    }

    private static function readResource($stream): string
    {
        $contents = stream_get_contents($stream);
        if ($contents === false) {
            throw new TorException('Could not read the upload stream');
        }

        return $contents;
    }

    private static function resourceName($stream, string $fallback): string
    {
        $meta = stream_get_meta_data($stream);
        $uri = (string) ($meta['uri'] ?? '');
        $path = parse_url($uri, PHP_URL_PATH);
        $name = is_string($path) ? basename(str_replace('\\', '/', $path)) : '';

        return $name !== '' ? $name : $fallback;
    }

    private static function stringify(mixed $value): string
    {
        if ($value === null) {
            return '';
        }
        if (is_bool($value)) {
            return $value ? '1' : '0';
        }
        if (is_scalar($value) || $value instanceof \Stringable) {
            return (string) $value;
        }

        throw new TorException('Form values must be scalar or stringable');
    }

    private static function assertPart(string $value): void
    {
        if (str_contains($value, "\r") || str_contains($value, "\n") || str_contains($value, "\0")) {
            throw new TorException('Multipart names, filenames and types cannot contain CR, LF or NUL');
        }
    }

    private static function quote(string $value): string
    {
        return str_replace(['\\', '"'], ['\\\\', '%22'], $value);
    }
}
