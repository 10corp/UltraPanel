<?php

$lang['Ultrapanel.name'] = 'UltraPanel';
$lang['Ultrapanel.description'] = 'Provision and manage UltraPanel shared hosting accounts and reseller accounts.';
$lang['Ultrapanel.module_row'] = 'UltraPanel Server';
$lang['Ultrapanel.module_row_plural'] = 'UltraPanel Servers';
$lang['Ultrapanel.module_group'] = 'UltraPanel Server Group';

$lang['Ultrapanel.add_module_row'] = 'Add Server';
$lang['Ultrapanel.add_module_group'] = 'Add Server Group';
$lang['Ultrapanel.manage.module_rows_title'] = 'UltraPanel Servers';
$lang['Ultrapanel.manage.module_groups_title'] = 'UltraPanel Server Groups';
$lang['Ultrapanel.manage.module_rows_heading.name'] = 'Server Label';
$lang['Ultrapanel.manage.module_rows_heading.hostname'] = 'Panel Hostname';
$lang['Ultrapanel.manage.module_rows_heading.options'] = 'Options';
$lang['Ultrapanel.manage.module_groups_heading.name'] = 'Group Name';
$lang['Ultrapanel.manage.module_groups_heading.servers'] = 'Server Count';
$lang['Ultrapanel.manage.module_groups_heading.options'] = 'Options';
$lang['Ultrapanel.manage.module_rows.edit'] = 'Edit';
$lang['Ultrapanel.manage.module_rows.delete'] = 'Delete';
$lang['Ultrapanel.manage.module_rows.confirm_delete'] = 'Are you sure you want to delete this server?';
$lang['Ultrapanel.manage.module_rows_no_results'] = 'There are no servers configured.';
$lang['Ultrapanel.manage.module_groups_no_results'] = 'There are no server groups configured.';

$lang['Ultrapanel.add_row.box_title'] = 'Add UltraPanel Server';
$lang['Ultrapanel.add_row.basic_title'] = 'Connection Settings';
$lang['Ultrapanel.add_row.add_btn'] = 'Add Server';
$lang['Ultrapanel.edit_row.box_title'] = 'Edit UltraPanel Server';
$lang['Ultrapanel.edit_row.basic_title'] = 'Connection Settings';
$lang['Ultrapanel.edit_row.add_btn'] = 'Update Server';

$lang['Ultrapanel.row_meta.server_name'] = 'Server Label';
$lang['Ultrapanel.row_meta.host_name'] = 'Panel Hostname (or Base URL)';
$lang['Ultrapanel.row_meta.port'] = 'Port';
$lang['Ultrapanel.row_meta.use_ssl'] = 'Use HTTPS';
$lang['Ultrapanel.row_meta.integration_id'] = 'Billing Integration ID (UUID)';
$lang['Ultrapanel.row_meta.api_key'] = 'Billing Key (opbk_...)';

$lang['Ultrapanel.package_fields.account_type'] = 'Account Type';
$lang['Ultrapanel.package_fields.type_account'] = 'Hosting Account';
$lang['Ultrapanel.package_fields.type_reseller'] = 'Reseller Account';
$lang['Ultrapanel.package_fields.plan'] = 'UltraPanel Plan / Reseller Package';
$lang['Ultrapanel.package_fields.node'] = 'Target Node Hostname (optional)';
$lang['Ultrapanel.package_fields.tooltip.plan'] = 'Exact name or UUID of the Plan (for Hosting Account) or Reseller Package (for Reseller Account) in UltraPanel.';
$lang['Ultrapanel.package_fields.tooltip.node'] = 'Optional web node hostname or UUID for hosting accounts. Leave blank to auto-select the least loaded ready node.';

$lang['Ultrapanel.service_field.domain'] = 'Primary Domain';
$lang['Ultrapanel.service_field.username'] = 'Username';
$lang['Ultrapanel.service_field.password'] = 'Password';

$lang['Ultrapanel.tab_actions'] = 'Control Panel';
$lang['Ultrapanel.tab_client_actions'] = 'Control Panel & Access';
$lang['Ultrapanel.tab_client_actions.heading_sso'] = 'One-Click Sign-In';
$lang['Ultrapanel.tab_client_actions.heading_password'] = 'Reset Password';
$lang['Ultrapanel.tab_client_actions.login_btn'] = 'Open UltraPanel';
$lang['Ultrapanel.tab_client_actions.field_password'] = 'New Password (min 8 chars)';
$lang['Ultrapanel.tab_client_actions.field_submit'] = 'Update Password';
$lang['Ultrapanel.tab_actions.status_heading'] = 'Provisioned Service Details';
$lang['Ultrapanel.tab_actions.status_label'] = 'Status';
$lang['Ultrapanel.tab_actions.type_label'] = 'Type';
$lang['Ultrapanel.tab_actions.username_label'] = 'Username';
$lang['Ultrapanel.tab_actions.plan_label'] = 'Plan / Package';
$lang['Ultrapanel.tab_actions.node_label'] = 'Node';

$lang['Ultrapanel.!error.server_name_valid'] = 'Please enter a server label.';
$lang['Ultrapanel.!error.host_name_valid'] = 'Please enter a valid panel hostname or URL.';
$lang['Ultrapanel.!error.port_valid'] = 'Port must be between 1 and 65535.';
$lang['Ultrapanel.!error.integration_id_valid'] = 'Billing Integration ID must be a valid UUID.';
$lang['Ultrapanel.!error.api_key_valid'] = 'Billing Key must start with opbk_.';
$lang['Ultrapanel.!error.api.internal'] = 'An internal error occurred connecting to UltraPanel.';
$lang['Ultrapanel.!error.meta[plan].empty'] = 'Please enter the UltraPanel plan or reseller package name.';
$lang['Ultrapanel.!error.meta[account_type].valid'] = 'Account type must be either account or reseller.';
$lang['Ultrapanel.!error.ultrapanel_username.format'] = 'Username must be 3–31 lowercase letters/digits starting with a letter.';
$lang['Ultrapanel.!error.ultrapanel_password.valid'] = 'Password must be at least 8 characters long and contain no line breaks.';
