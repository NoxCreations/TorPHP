<?php

declare(strict_types=1);

require __DIR__ . '/../autoload.php';

use Torv3\Stream\Resolver;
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

function answer(int $type, string $value): string
{
    return chr($type) . chr(strlen($value)) . $value . pack('N', 60);
}

$answers = Resolver::parse(
    answer(Resolver::ANSWER_IPV4, inet_pton('192.0.2.7'))
    . answer(Resolver::ANSWER_IPV6, inet_pton('2001:db8::1'))
);
check('IPv4 and IPv6 answers decode', $answers === ['192.0.2.7', '2001:db8::1'], implode(',', $answers));

$host = Resolver::parse(answer(Resolver::ANSWER_HOSTNAME, 'example.com'));
check('hostname answer decodes', $host === ['example.com']);

$truncated = false;
try {
    Resolver::parse(chr(Resolver::ANSWER_IPV4) . chr(4) . "\x01\x02");
} catch (TorException) {
    $truncated = true;
}
check('truncated answer is rejected', $truncated);

$transient = false;
try {
    Resolver::parse(answer(Resolver::ANSWER_ERROR_TRANSIENT, ''));
} catch (TorException $e) {
    $transient = str_contains($e->getMessage(), 'transient');
}
check('transient failure is named', $transient);

$unknown = false;
try {
    Resolver::parse(answer(0x42, 'x'));
} catch (TorException) {
    $unknown = true;
}
check('unknown answer type is rejected', $unknown);

$empty = false;
try {
    Resolver::parse('');
} catch (TorException) {
    $empty = true;
}
check('empty answer set is rejected', $empty);

echo "\nPassed: {$passed}   Failed: {$failed}\n";
exit($failed === 0 ? 0 : 1);
