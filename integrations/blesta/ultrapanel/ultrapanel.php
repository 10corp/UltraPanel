<?php

/**
 * Clean-room Blesta provisioning module for UltraPanel.
 *
 * Uses UltraPanel's signed /api/v1/provisioning/* API (HMAC-SHA256 with timestamp
 * and nonce) to provision and manage both Shared Hosting accounts and Reseller accounts.
 */
class Ultrapanel extends Module
{
    /** @var callable|null Optional HTTP transport override for offline testing */
    private $httpTransport = null;

    public function __construct()
    {
        if (method_exists($this, 'loadConfig')) {
            $this->loadConfig(dirname(__FILE__) . DS . 'config.json');
        }
        if (class_exists('Loader')) {
            Loader::loadComponents($this, ['Input']);
        }
        if (class_exists('Language')) {
            Language::loadLang('ultrapanel', null, dirname(__FILE__) . DS . 'language' . DS);
        }
    }

    /**
     * Allows unit tests to stub HTTP responses without network I/O.
     */
    public function setHttpTransport(?callable $transport): void
    {
        $this->httpTransport = $transport;
    }

    /**
     * Computes X-UltraPanel-Signature matching internal/billingsig.
     */
    public static function signature(string $key, int $ts, string $nonce, string $method, string $uri, string $body): string
    {
        $msg = $ts . "\n" . $nonce . "\n" . $method . "\n" . $uri . "\n" . $body;
        return 't=' . $ts . ',n=' . $nonce . ',v1=' . hash_hmac('sha256', $msg, $key);
    }

    public function manageModule($module, array &$vars)
    {
        $this->view = new View('manage', 'default');
        $this->view->base_uri = $this->base_uri;
        $this->view->setDefaultView('components' . DS . 'modules' . DS . 'ultrapanel' . DS);
        Loader::loadHelpers($this, ['Form', 'Html', 'Widget']);
        $this->view->set('module', $module);
        return $this->view->fetch();
    }

    public function manageAddRow(array &$vars)
    {
        $this->view = new View('add_row', 'default');
        $this->view->base_uri = $this->base_uri;
        $this->view->setDefaultView('components' . DS . 'modules' . DS . 'ultrapanel' . DS);
        Loader::loadHelpers($this, ['Form', 'Html', 'Widget']);
        if (!empty($vars)) {
            if (empty($vars['use_ssl'])) {
                $vars['use_ssl'] = 'false';
            }
        }
        $this->view->set('vars', (object)$vars);
        return $this->view->fetch();
    }

    public function manageEditRow($module_row, array &$vars)
    {
        $this->view = new View('edit_row', 'default');
        $this->view->base_uri = $this->base_uri;
        $this->view->setDefaultView('components' . DS . 'modules' . DS . 'ultrapanel' . DS);
        Loader::loadHelpers($this, ['Form', 'Html', 'Widget']);
        if (empty($vars)) {
            $vars = $module_row->meta;
        } elseif (empty($vars['use_ssl'])) {
            $vars['use_ssl'] = 'false';
        }
        $this->view->set('vars', (object)$vars);
        return $this->view->fetch();
    }

    public function addModuleRow(array &$vars)
    {
        $meta_fields = ['server_name', 'host_name', 'port', 'use_ssl', 'integration_id', 'api_key'];
        $encrypted_fields = ['api_key'];

        if (!isset($vars['use_ssl'])) {
            $vars['use_ssl'] = 'true';
        }
        $this->Input->setRules($this->getRowRules($vars));
        if ($this->Input->validates($vars)) {
            $metaObj = (object)$vars;
            $ping = $this->apiRequest($metaObj, 'GET', '/ping');
            if ($this->Input->errors()) {
                return null;
            }
            if (empty($ping['ok'])) {
                $this->Input->setErrors(['api' => ['internal' => $this->tr('Ultrapanel.!error.api.internal')]]);
                return null;
            }
            $meta = [];
            foreach ($vars as $key => $value) {
                if (in_array($key, $meta_fields, true)) {
                    $meta[] = [
                        'key' => $key,
                        'value' => $value,
                        'encrypted' => in_array($key, $encrypted_fields, true) ? 1 : 0,
                    ];
                }
            }
            return $meta;
        }
        return null;
    }

    public function editModuleRow($module_row, array &$vars)
    {
        $vars['api_key'] = !empty($vars['api_key']) ? $vars['api_key'] : ($module_row->meta->api_key ?? '');
        return $this->addModuleRow($vars);
    }

    public function getPackageFields($vars = null)
    {
        Loader::loadHelpers($this, ['Html']);
        $fields = new ModuleFields();

        $type = $fields->label($this->tr('Ultrapanel.package_fields.account_type'), 'ultrapanel_account_type');
        $type->attach(
            $fields->fieldSelect(
                'meta[account_type]',
                [
                    'account' => $this->tr('Ultrapanel.package_fields.type_account'),
                    'reseller' => $this->tr('Ultrapanel.package_fields.type_reseller'),
                ],
                $vars->meta['account_type'] ?? 'account',
                ['id' => 'ultrapanel_account_type']
            )
        );
        $fields->setField($type);

        $plan = $fields->label($this->tr('Ultrapanel.package_fields.plan'), 'ultrapanel_plan');
        $plan->attach(
            $fields->fieldText(
                'meta[plan]',
                $vars->meta['plan'] ?? null,
                ['id' => 'ultrapanel_plan']
            )
        );
        $tooltip = $fields->tooltip($this->tr('Ultrapanel.package_fields.tooltip.plan'));
        $plan->attach($tooltip);
        $fields->setField($plan);

        $node = $fields->label($this->tr('Ultrapanel.package_fields.node'), 'ultrapanel_node');
        $node->attach(
            $fields->fieldText(
                'meta[node]',
                $vars->meta['node'] ?? null,
                ['id' => 'ultrapanel_node']
            )
        );
        $node->attach($fields->tooltip($this->tr('Ultrapanel.package_fields.tooltip.node')));
        $fields->setField($node);

        return $fields;
    }

    public function validatePackage($package, array $vars = null)
    {
        $rules = [
            'meta[account_type]' => [
                'valid' => [
                    'rule' => ['in_array', ['account', 'reseller']],
                    'message' => $this->tr('Ultrapanel.!error.meta[account_type].valid'),
                ],
            ],
            'meta[plan]' => [
                'empty' => [
                    'rule' => 'isEmpty',
                    'negate' => true,
                    'message' => $this->tr('Ultrapanel.!error.meta[plan].empty'),
                ],
            ],
        ];
        $this->Input->setRules($rules);
        return $this->Input->validates($vars ?? []);
    }

    public function getAdminAddFields($package, $vars = null)
    {
        return $this->buildServiceFields($package, $vars, true);
    }

    public function getAdminEditFields($package, $vars = null)
    {
        return $this->buildServiceFields($package, $vars, true);
    }

    public function getClientAddFields($package, $vars = null)
    {
        return $this->buildServiceFields($package, $vars, false);
    }

    private function buildServiceFields($package, $vars, bool $admin): ModuleFields
    {
        Loader::loadHelpers($this, ['Html']);
        $fields = new ModuleFields();
        $acctType = $package->meta->account_type ?? 'account';

        if ($acctType !== 'reseller') {
            $domain = $fields->label($this->tr('Ultrapanel.service_field.domain'), 'ultrapanel_domain');
            $domain->attach(
                $fields->fieldText('ultrapanel_domain', $vars->ultrapanel_domain ?? ($vars->domain ?? null), ['id' => 'ultrapanel_domain'])
            );
            $fields->setField($domain);
        }

        if ($admin || !isset($vars->ultrapanel_username)) {
            $username = $fields->label($this->tr('Ultrapanel.service_field.username'), 'ultrapanel_username');
            $username->attach(
                $fields->fieldText('ultrapanel_username', $vars->ultrapanel_username ?? null, ['id' => 'ultrapanel_username'])
            );
            $fields->setField($username);
        }

        $password = $fields->label($this->tr('Ultrapanel.service_field.password'), 'ultrapanel_password');
        $password->attach(
            $fields->fieldPassword('ultrapanel_password', ['id' => 'ultrapanel_password', 'value' => $vars->ultrapanel_password ?? ''])
        );
        $fields->setField($password);

        return $fields;
    }

    public function validateService($package, array $vars = null)
    {
        $this->Input->setRules($this->getServiceRules($vars));
        return $this->Input->validates($vars ?? []);
    }

    public function validateServiceEdit($service, array $vars = null)
    {
        $this->Input->setRules($this->getServiceRules($vars, true));
        return $this->Input->validates($vars ?? []);
    }

    public function addService($package, array $vars = null, $parent_package = null, $parent_service = null, $status = 'pending')
    {
        $row = $this->getModuleRow();
        if (!$row) {
            $this->Input->setErrors(['module_row' => ['missing' => $this->tr('Ultrapanel.!error.api.internal')]]);
            return null;
        }
        $params = $vars ?? [];
        $acctType = ($package->meta->account_type ?? 'account') === 'reseller' ? 'reseller' : 'account';
        $domain = strtolower(trim((string)($params['ultrapanel_domain'] ?? $params['domain'] ?? '')));
        $username = strtolower(trim((string)($params['ultrapanel_username'] ?? '')));
        if ($username === '') {
            $username = $this->generateUsername($domain !== '' ? $domain : ('u' . bin2hex(random_bytes(3))));
        }
        $extId = trim((string)($params['ultrapanel_external_id'] ?? ''));
        if ($extId === '') {
            $extId = 'blesta_' . bin2hex(random_bytes(8));
        }
        $password = (string)($params['ultrapanel_password'] ?? '');
        if (!$this->validateService($package, ['ultrapanel_username' => $username, 'ultrapanel_password' => $password])) {
            return null;
        }

        if (($params['use_module'] ?? 'true') === 'true') {
            $email = $this->resolveClientEmail($params);
            $payload = [
                'type' => $acctType,
                'external_id' => $extId,
                'username' => $username,
                'email' => $email,
                'plan' => (string)($package->meta->plan ?? ''),
            ];
            if ($password !== '') {
                $payload['password'] = $password;
            }
            if ($acctType === 'account') {
                if ($domain !== '') {
                    $payload['domain'] = $domain;
                }
                if (!empty($package->meta->node)) {
                    $payload['node'] = (string)$package->meta->node;
                }
            }
            $resp = $this->apiRequest($row->meta, 'POST', '/accounts', $payload);
            if ($this->Input->errors()) {
                return null;
            }
            if ($password === '' && !empty($resp['password'])) {
                $password = (string)$resp['password'];
            }
        }

        $out = [
            ['key' => 'ultrapanel_external_id', 'value' => $extId, 'encrypted' => 0],
            ['key' => 'ultrapanel_account_type', 'value' => $acctType, 'encrypted' => 0],
            ['key' => 'ultrapanel_username', 'value' => $username, 'encrypted' => 0],
            ['key' => 'ultrapanel_password', 'value' => $password, 'encrypted' => 1],
        ];
        if ($domain !== '') {
            $out[] = ['key' => 'ultrapanel_domain', 'value' => $domain, 'encrypted' => 0];
        }
        return $out;
    }

    public function editService($package, $service, array $vars = null, $parent_package = null, $parent_service = null)
    {
        $row = $this->getModuleRow();
        $fields = $this->serviceFieldsToObject($service->fields);
        $params = $vars ?? [];
        if (!$this->validateServiceEdit($service, $params)) {
            return null;
        }

        $password = (string)($params['ultrapanel_password'] ?? '');
        if (($params['use_module'] ?? 'true') === 'true' && $password !== '' && !empty($fields->ultrapanel_external_id)) {
            $this->apiRequest($row->meta, 'PUT', '/accounts/' . rawurlencode($fields->ultrapanel_external_id) . '/password', [
                'password' => $password,
            ]);
            if ($this->Input->errors()) {
                return null;
            }
        } else {
            $password = (string)($fields->ultrapanel_password ?? '');
        }

        $out = [
            ['key' => 'ultrapanel_external_id', 'value' => $fields->ultrapanel_external_id ?? '', 'encrypted' => 0],
            ['key' => 'ultrapanel_account_type', 'value' => $fields->ultrapanel_account_type ?? 'account', 'encrypted' => 0],
            ['key' => 'ultrapanel_username', 'value' => $fields->ultrapanel_username ?? '', 'encrypted' => 0],
            ['key' => 'ultrapanel_password', 'value' => $password, 'encrypted' => 1],
        ];
        if (!empty($fields->ultrapanel_domain)) {
            $out[] = ['key' => 'ultrapanel_domain', 'value' => $fields->ultrapanel_domain, 'encrypted' => 0];
        }
        return $out;
    }

    public function suspendService($package, $service, $parent_package = null, $parent_service = null)
    {
        $row = $this->getModuleRow();
        $fields = $this->serviceFieldsToObject($service->fields);
        if (!empty($fields->ultrapanel_external_id)) {
            $this->apiRequest($row->meta, 'POST', '/accounts/' . rawurlencode($fields->ultrapanel_external_id) . '/suspend', [
                'reason' => 'Suspended by Blesta',
            ]);
        }
        return null;
    }

    public function unsuspendService($package, $service, $parent_package = null, $parent_service = null)
    {
        $row = $this->getModuleRow();
        $fields = $this->serviceFieldsToObject($service->fields);
        if (!empty($fields->ultrapanel_external_id)) {
            $this->apiRequest($row->meta, 'POST', '/accounts/' . rawurlencode($fields->ultrapanel_external_id) . '/unsuspend');
        }
        return null;
    }

    public function cancelService($package, $service, $parent_package = null, $parent_service = null)
    {
        $row = $this->getModuleRow();
        $fields = $this->serviceFieldsToObject($service->fields);
        if (!empty($fields->ultrapanel_external_id)) {
            $this->apiRequest($row->meta, 'DELETE', '/accounts/' . rawurlencode($fields->ultrapanel_external_id));
        }
        return null;
    }

    public function renewService($package, $service, $parent_package = null, $parent_service = null)
    {
        return null;
    }

    public function changeServicePackage($package_from, $package_to, $service, $parent_package = null, $parent_service = null)
    {
        $row = $this->getModuleRow();
        $fields = $this->serviceFieldsToObject($service->fields);
        if (!empty($fields->ultrapanel_external_id)) {
            $this->apiRequest($row->meta, 'PUT', '/accounts/' . rawurlencode($fields->ultrapanel_external_id) . '/plan', [
                'plan' => (string)($package_to->meta->plan ?? ''),
            ]);
        }
        return null;
    }

    public function getAdminTabs($package)
    {
        return ['tabActions' => $this->tr('Ultrapanel.tab_actions')];
    }

    public function getClientTabs($package)
    {
        return ['tabClientActions' => $this->tr('Ultrapanel.tab_client_actions')];
    }

    public function tabActions($package, $service, array $get = null, array $post = null, array $files = null)
    {
        return $this->renderActionsTab('tab_actions', $package, $service, $post, true);
    }

    public function tabClientActions($package, $service, array $get = null, array $post = null, array $files = null)
    {
        return $this->renderActionsTab('tab_client_actions', $package, $service, $post, false);
    }

    /**
     * Generates a single-use SSO login link directly (also used by tabs and tests).
     */
    public function getLoginLink($service): ?string
    {
        $row = $this->getModuleRow($service->module_row_id ?? null);
        $fields = $this->serviceFieldsToObject($service->fields);
        if (!$row || empty($fields->ultrapanel_external_id)) {
            return null;
        }
        $resp = $this->apiRequest($row->meta, 'POST', '/accounts/' . rawurlencode($fields->ultrapanel_external_id) . '/login-link');
        if ($this->Input->errors() || empty($resp['url'])) {
            return null;
        }
        return (string)$resp['url'];
    }

    private function renderActionsTab(string $template, $package, $service, ?array $post, bool $admin)
    {
        $this->view = new View($template, 'default');
        $this->view->base_uri = $this->base_uri;
        $this->view->setDefaultView('components' . DS . 'modules' . DS . 'ultrapanel' . DS);
        Loader::loadHelpers($this, ['Form', 'Html']);

        $row = $this->getModuleRow($service->module_row_id ?? null);
        $fields = $this->serviceFieldsToObject($service->fields);
        $loginUrl = '';
        $statusInfo = [];

        if ($row && !empty($fields->ultrapanel_external_id)) {
            if (!empty($post['ultrapanel_login'])) {
                $loginUrl = (string)($this->getLoginLink($service) ?? '');
            } elseif (!empty($post['ultrapanel_password'])) {
                $pw = (string)$post['ultrapanel_password'];
                if ($this->validateServiceEdit($service, ['ultrapanel_password' => $pw])) {
                    $this->apiRequest($row->meta, 'PUT', '/accounts/' . rawurlencode($fields->ultrapanel_external_id) . '/password', [
                        'password' => $pw,
                    ]);
                }
            }
            if ($admin) {
                $statusInfo = $this->apiRequest($row->meta, 'GET', '/accounts/' . rawurlencode($fields->ultrapanel_external_id));
            }
        }

        $this->view->set('service_fields', $fields);
        $this->view->set('login_url', $loginUrl);
        $this->view->set('status_info', $statusInfo);
        $this->view->set('package', $package);
        $this->view->set('service_id', $service->id ?? '');
        $this->view->set('client_id', $service->client_id ?? '');
        return $this->view->fetch();
    }

    public function generateUsername(string $seed): string
    {
        $clean = preg_replace('/[^a-z0-9]/', '', strtolower($seed)) ?? '';
        $clean = preg_replace('/^[^a-z]+/', '', $clean) ?? '';
        $prefix = substr($clean !== '' ? $clean : 'up', 0, 8);
        $suffix = substr(bin2hex(random_bytes(3)), 0, 5);
        $out = $prefix . $suffix;
        return strlen($out) < 3 ? 'u' . $out . '0' : $out;
    }

    private function resolveClientEmail(array $params): string
    {
        if (!empty($params['client_email'])) {
            return (string)$params['client_email'];
        }
        if (class_exists('Loader') && isset($params['client_id'])) {
            Loader::loadModels($this, ['Clients']);
            if (isset($this->Clients) && ($client = $this->Clients->get($params['client_id'], false))) {
                return (string)$client->email;
            }
        }
        return 'customer@example.invalid';
    }

    private function getRowRules(array &$vars): array
    {
        return [
            'server_name' => [
                'empty' => [
                    'rule' => 'isEmpty',
                    'negate' => true,
                    'message' => $this->tr('Ultrapanel.!error.server_name_valid'),
                ],
            ],
            'host_name' => [
                'empty' => [
                    'rule' => 'isEmpty',
                    'negate' => true,
                    'message' => $this->tr('Ultrapanel.!error.host_name_valid'),
                ],
            ],
            'port' => [
                'valid' => [
                    'rule' => function ($val) {
                        return $val === '' || $val === null || (ctype_digit((string)$val) && (int)$val >= 1 && (int)$val <= 65535);
                    },
                    'message' => $this->tr('Ultrapanel.!error.port_valid'),
                ],
            ],
            'integration_id' => [
                'format' => [
                    'rule' => ['matches', '/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i'],
                    'message' => $this->tr('Ultrapanel.!error.integration_id_valid'),
                ],
            ],
            'api_key' => [
                'format' => [
                    'rule' => ['matches', '/^opbk_[A-Za-z0-9_-]{20,}$/'],
                    'message' => $this->tr('Ultrapanel.!error.api_key_valid'),
                ],
            ],
        ];
    }

    private function getServiceRules(?array $vars, bool $edit = false): array
    {
        $rules = [
            'ultrapanel_password' => [
                'valid' => [
                    'if_set' => true,
                    'rule' => function ($val) {
                        if ($val === '' || $val === null) {
                            return true;
                        }
                        return mb_strlen((string)$val, 'UTF-8') >= 8
                            && strlen((string)$val) <= 256
                            && !preg_match('/[\x00\r\n]/', (string)$val);
                    },
                    'message' => $this->tr('Ultrapanel.!error.ultrapanel_password.valid'),
                ],
            ],
        ];
        if (!$edit) {
            $rules['ultrapanel_username'] = [
                'format' => [
                    'if_set' => true,
                    'rule' => ['matches', '/^[a-z][a-z0-9]{2,30}$/'],
                    'message' => $this->tr('Ultrapanel.!error.ultrapanel_username.format'),
                ],
            ];
        }
        return $rules;
    }

    private function apiRequest(stdClass $meta, string $method, string $path, ?array $payload = null): array
    {
        $base = $this->buildBaseURL($meta);
        $uri = '/api/v1/provisioning' . $path;
        $body = $payload === null ? '' : json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);

        $nonce = bin2hex(random_bytes(16));
        $ts = time();
        $sig = self::signature((string)$meta->api_key, $ts, $nonce, $method, $uri, $body);
        $headers = [
            'X-UltraPanel-Integration: ' . (string)$meta->integration_id,
            'X-UltraPanel-Signature: ' . $sig,
            'Accept: application/json',
        ];
        if ($body !== '') {
            $headers[] = 'Content-Type: application/json';
        }

        if ($this->httpTransport !== null) {
            [$status, $raw] = ($this->httpTransport)($method, $base . $uri, $uri, $headers, $body);
        } else {
            [$status, $raw] = $this->sendCurl($method, $base . $uri, $headers, $body);
        }

        $decoded = json_decode($raw, true);
        if (!is_array($decoded)) {
            $decoded = [];
        }
        if ($status < 200 || $status >= 300) {
            $msg = isset($decoded['error']) && is_string($decoded['error'])
                ? $decoded['error']
                : $this->tr('Ultrapanel.!error.api.internal');
            $this->Input->setErrors(['api' => ['error' => $msg]]);
            return [];
        }
        return $decoded;
    }

    private function sendCurl(string $method, string $url, array $headers, string $body): array
    {
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_TIMEOUT => 30,
            CURLOPT_CONNECTTIMEOUT => 10,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
        ]);
        if ($body !== '') {
            curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
        }
        $raw = curl_exec($ch);
        $status = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $err = curl_error($ch);
        curl_close($ch);
        if ($raw === false) {
            return [0, json_encode(['error' => 'Connection to UltraPanel failed: ' . $err])];
        }
        return [$status, $raw];
    }

    private function buildBaseURL(stdClass $meta): string
    {
        $host = trim((string)($meta->host_name ?? ''));
        $useSsl = ($meta->use_ssl ?? 'true') !== 'false' && ($meta->use_ssl ?? 'true') !== '0';
        if (preg_match('#^https?://#i', $host)) {
            $base = rtrim($host, '/');
        } else {
            $scheme = $useSsl ? 'https' : 'http';
            $port = trim((string)($meta->port ?? ''));
            $base = $scheme . '://' . $host . ($port !== '' ? ':' . $port : '');
        }
        return $base;
    }

    private function tr(string $key): string
    {
        if (class_exists('Language')) {
            return Language::_($key, true);
        }
        return $key;
    }
}
