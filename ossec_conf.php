<?php

/* OSSEC Configuration for the UI. Make sure to set
 * right ossec_dir in here. If your server does not
 * have much memory available, reduce the max_alerts
 * variable to something smaller.
 */

/* Ossec directory */
$ossec_dir = getenv('OSSEC_DIR') ?: "/var/ossec";

/* Private, web-server-writable directory outside the document root. */
$ossec_cache_dir = getenv('OSSEC_CACHE_DIR') ?: "/var/cache/ossec-wui";


/* Maximum alerts per page */
$ossec_max_alerts_per_page = 1000;


/* Default search values */
$ossec_search_level = 7;
$ossec_search_time = 14400;


/* Default refreshing time */
$ossec_refresh_time = 90;

?>
