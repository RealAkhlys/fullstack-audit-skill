<?php
/**
 * Plugin Name: Partner Sync (Synthetic Eval)
 * Version: 0.1.0
 */

if (!defined('ABSPATH')) {
    exit;
}

add_action('rest_api_init', function () {
    // Deliberate vulnerability: public REST endpoint exposing partner orders.
    register_rest_route('partner/v1', '/export', [
        'methods' => 'GET',
        'callback' => 'partner_export_orders',
        'permission_callback' => '__return_true',
    ]);
});

function partner_export_orders($request)
{
    global $wpdb;
    $email = $request->get_param('email');
    // Deliberate vulnerability: SQL injection via interpolated input in $wpdb->get_results.
    return $wpdb->get_results("SELECT * FROM {$wpdb->prefix}orders WHERE email = '$email'");
}

// Safe calibration control: prepared query and escaped HTML output.
function partner_render_my_status(): void
{
    global $wpdb;
    $uid = get_current_user_id();
    $sql = $wpdb->prepare(
        "SELECT id, status FROM {$wpdb->prefix}orders WHERE user_id = %d",
        $uid
    );
    $row = $wpdb->get_row($sql);
    if ($row) {
        echo '<p>' . esc_html($row->status) . '</p>';
    }
}
