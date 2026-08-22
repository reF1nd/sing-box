!!! quote "Changes in sing-box 1.15.0"

    :material-plus: [external_ui_update_interval](#external_ui_update_interval)

!!! quote "Changes in sing-box 1.14.0"

    :material-plus: [external_ui_http_client](#external_ui_http_client)
    :material-delete-clock: [external_ui_download_detour](#external_ui_download_detour)

!!! quote "Changes in sing-box 1.10.0"

    :material-plus: [access_control_allow_origin](#access_control_allow_origin)  
    :material-plus: [access_control_allow_private_network](#access_control_allow_private_network)

!!! quote "Changes in sing-box 1.8.0"

    :material-delete-alert: [store_mode](#store_mode)  
    :material-delete-alert: [store_selected](#store_selected)  
    :material-delete-alert: [store_fakeip](#store_fakeip)  
    :material-delete-alert: [cache_file](#cache_file)  
    :material-delete-alert: [cache_id](#cache_id)

### Structure

=== "Structure"

    ```json
    {
      "external_controller": "127.0.0.1:9090",
      "external_ui": "",
      "external_ui_download_url": "",
      "external_ui_http_client": "", // or {}
      "external_ui_update_interval": "",
      "secret": "",
      "default_mode": "",
      "access_control_allow_origin": [],
      "access_control_allow_private_network": false,
      
      // Deprecated

      "external_ui_download_detour": "",
      "store_mode": false,
      "store_selected": false,
      "store_fakeip": false,
      "cache_file": "",
      "cache_id": ""
    }
    ```

=== "Example (online)"

    !!! question "Since sing-box 1.10.0"

    ```json
    {
      "external_controller": "127.0.0.1:9090",
      "access_control_allow_origin": [
        "http://127.0.0.1",
        "http://yacd.haishan.me"
      ],
      "access_control_allow_private_network": true
    }
    ```

=== "Example (download)"

    !!! question "Since sing-box 1.10.0"

    ```json
    {
      "external_controller": "0.0.0.0:9090",
      "external_ui": "dashboard"
      // "external_ui_http_client": "my-http-client"
    }
    ```

!!! note ""

    You can ignore the JSON Array [] tag when the content is only one item

!!! info "Observability API"

    When [experimental observability](observability.md) is enabled, its dedicated
    `/observability/v1` HTTP API is mounted on this controller and protected by
    the same `secret`.

### Fields

#### external_controller

RESTful web API listening address. Clash API will be disabled if empty.

#### external_ui

A relative path to the configuration directory or an absolute path to a
directory in which you put some static web resource. sing-box will then
serve it at `http://{{external-controller}}/ui`.

#### external_ui_download_url

ZIP download URL for the external UI, will be used if the specified `external_ui` directory is empty.

`https://github.com/MetaCubeX/Yacd-meta/archive/gh-pages.zip` will be used if empty.

#### external_ui_http_client

!!! question "Since sing-box 1.14.0"

HTTP Client for downloading external UI.

See [HTTP Client Fields](/configuration/shared/http-client/) for details.

If empty, the default HTTP client is used: the client selected by
[`route.default_http_client`](/configuration/route/#default_http_client), or the first top-level `http_clients` entry if no default tag is specified.

When external UI downloading is enabled, the client configuration is validated at startup, even if UI files already exist.
This field cannot be combined with `external_ui_download_detour`.

!!! failure "Implicit default deprecated in sing-box 1.14.0"

    If neither a client nor the legacy download detour is configured, downloads fall back to the implicit HTTP client using the default outbound.
    This fallback is deprecated in sing-box 1.14.0 and will be removed in sing-box 1.16.0. Define `http_clients` or configure this field explicitly.

#### external_ui_download_detour

!!! failure "Deprecated in sing-box 1.14.0"

    `external_ui_download_detour` is deprecated in sing-box 1.14.0 and will be removed in sing-box 1.16.0, use `external_ui_http_client` instead.

The tag of the outbound to download the external UI.

#### external_ui_update_interval

!!! question "Since sing-box 1.15.0"

Update interval for the external UI. Disabled by default (omit this field or set to `0` / `0s` to disable automatic updates).

The minimum interval is one hour.

When `cache_file.enabled` is enabled, changing `external_ui_download_url` causes the external UI to be downloaded again.

#### secret

Secret for the RESTful API (optional)
Authenticate by spedifying HTTP header `Authorization: Bearer ${secret}`
ALWAYS set a secret if RESTful API is listening on 0.0.0.0

#### default_mode

Default mode in clash, `Rule` will be used if empty.

This setting has no direct effect, but can be used in routing and DNS rules via the `clash_mode` rule item.

#### access_control_allow_origin

!!! question "Since sing-box 1.10.0"

CORS allowed origins, `*` will be used if empty.

To access the Clash API on a private network from a public website, you must explicitly specify it in `access_control_allow_origin` instead of using `*`.

#### access_control_allow_private_network

!!! question "Since sing-box 1.10.0"

Allow access from private network.

To access the Clash API on a private network from a public website, `access_control_allow_private_network` must be enabled.

#### store_mode

!!! failure "Deprecated in sing-box 1.8.0"

    `store_mode` is deprecated in Clash API and enabled by default if `cache_file.enabled`.

Store Clash mode in cache file.

#### store_selected

!!! failure "Deprecated in sing-box 1.8.0"

    `store_selected` is deprecated in Clash API and enabled by default if `cache_file.enabled`.

!!! note ""

    The tag must be set for target outbounds.

Store selected outbound for the `Selector` outbound in cache file.

#### store_fakeip

!!! failure "Deprecated in sing-box 1.8.0"

    `store_selected` is deprecated in Clash API and migrated to `cache_file.store_fakeip`.

Store fakeip in cache file.

#### cache_file

!!! failure "Deprecated in sing-box 1.8.0"

    `cache_file` is deprecated in Clash API and migrated to `cache_file.enabled` and `cache_file.path`.

Cache file path, `cache.db` will be used if empty.

#### cache_id

!!! failure "Deprecated in sing-box 1.8.0"

    `cache_id` is deprecated in Clash API and migrated to `cache_file.cache_id`.

Identifier in cache file.

If not empty, configuration specified data will use a separate store keyed by it.
