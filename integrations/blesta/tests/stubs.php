<?php

declare(strict_types=1);

if (!defined('DS')) {
    define('DS', DIRECTORY_SEPARATOR);
}

class InputStub
{
    private array $rules = [];
    private array $errors = [];

    public function setRules(array $rules): void
    {
        $this->rules = $rules;
    }

    public function validates(array $vars): bool
    {
        $this->errors = [];
        foreach ($this->rules as $field => $set) {
            foreach ($set as $name => $r) {
                $val = $this->readField($vars, $field);
                if (!empty($r['if_set']) && $val === null) {
                    continue;
                }
                $ok = $this->evalRule($r['rule'], $val);
                if (!empty($r['negate'])) {
                    $ok = !$ok;
                }
                if (!$ok) {
                    $this->errors[$field][$name] = $r['message'] ?? 'invalid';
                    break;
                }
            }
        }
        return $this->errors === [];
    }

    public function setErrors(array $errors): void
    {
        $this->errors = $errors;
    }

    public function errors(): array|false
    {
        return $this->errors === [] ? false : $this->errors;
    }

    private function readField(array $vars, string $field): mixed
    {
        if (preg_match('/^meta\[([^\]]+)\]$/', $field, $m)) {
            return $vars['meta'][$m[1]] ?? null;
        }
        return $vars[$field] ?? null;
    }

    private function evalRule(mixed $rule, mixed $val): bool
    {
        if (is_callable($rule)) {
            return (bool)$rule($val);
        }
        if ($rule === 'isEmpty') {
            return $val === null || $val === '';
        }
        if (is_array($rule)) {
            return match ($rule[0]) {
                'in_array' => in_array($val, $rule[1], true),
                'matches' => is_string($val) && preg_match($rule[1], $val) === 1,
                default => false,
            };
        }
        return true;
    }
}

class Language
{
    private static array $lang = [];

    public static function loadLang(string $file, ?string $lang, string $dir): void
    {
        $path = rtrim($dir, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . 'en_us' . DIRECTORY_SEPARATOR . $file . '.php';
        if (is_file($path)) {
            require $path;
            if (isset($lang) && is_array($lang)) {
                self::$lang = array_merge(self::$lang, $lang);
            }
        }
    }

    public static function _(string $key, bool $return = false): string
    {
        $val = self::$lang[$key] ?? $key;
        if (!$return) {
            echo $val;
        }
        return $val;
    }
}

class Loader
{
    public static function loadComponents(object $obj, array $components): void
    {
        foreach ($components as $c) {
            if ($c === 'Input') {
                $obj->Input = new InputStub();
            }
        }
    }

    public static function loadHelpers(object $obj, array $helpers): void {}
    public static function loadModels(object $obj, array $models): void {}
}

class ModuleFields
{
    public array $fields = [];
    public function label(string $name, ?string $for = null): object
    {
        return new class($name, $for) {
            public array $children = [];
            public function __construct(public string $name, public ?string $for) {}
            public function attach(mixed $c): void { $this->children[] = $c; }
        };
    }
    public function fieldText(string $name, mixed $val = null, array $attr = []): array { return ['text', $name, $val, $attr]; }
    public function fieldPassword(string $name, array $attr = []): array { return ['password', $name, $attr]; }
    public function fieldSelect(string $name, array $opts, mixed $val = null, array $attr = []): array { return ['select', $name, $opts, $val, $attr]; }
    public function tooltip(string $msg): array { return ['tooltip', $msg]; }
    public function setField(object $label): void { $this->fields[] = $label; }
}

class Module
{
    public InputStub $Input;
    public ?object $moduleRow = null;
    public string $base_uri = '/admin/';
    public function loadConfig(string $path): void {}
    public function setModuleRow(object $row): void { $this->moduleRow = $row; }
    public function getModuleRow(?int $id = null): ?object { return $this->moduleRow; }
    public function serviceFieldsToObject(array $fields): stdClass
    {
        $obj = new stdClass();
        foreach ($fields as $f) {
            $obj->{$f->key} = $f->value;
        }
        return $obj;
    }
}
