#!/usr/bin/env python3
# Copyright 2026 Shih-Yuan Lee (FourDollars)
# See LICENSE file for licensing details.

"""Charm for webhook-relay service.

This charm deploys the webhook-relay service in three operational modes:
- server: SSE relay server accepting webhooks and broadcasting via SSE
- client: Relay client connecting to webhook server and decrypting messages
- hybrid: both of the above on the same unit at the same time
"""

import base64
import logging
import os
import re
import socket
import subprocess
from pathlib import Path
from urllib.parse import urlparse

from ops.charm import CharmBase
from ops.framework import StoredState
from ops.main import main
from ops.model import ActiveStatus, BlockedStatus, MaintenanceStatus

logger = logging.getLogger(__name__)

SYSTEMD_DIR = "/etc/systemd/system"
LEGACY_SERVICE = "webhook-relay"
SERVICES = {
    "server": "webhook-relay-server",
    "client": "webhook-relay-client",
}
MODE_COMPONENTS = {
    "server": ("server",),
    "client": ("client",),
    "hybrid": ("server", "client"),
}
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
WILDCARD_HOSTS = {"0.0.0.0", "::", ""}
JUJU_PROXY_ENV_MAP = (
    ("JUJU_CHARM_HTTP_PROXY", "http_proxy"),
    ("JUJU_CHARM_HTTPS_PROXY", "https_proxy"),
    ("JUJU_CHARM_NO_PROXY", "no_proxy"),
)


class WebhookRelayCharm(CharmBase):
    """Charm for the webhook-relay service."""

    _stored = StoredState()

    def __init__(self, *args):
        super().__init__(*args)
        self._stored.set_default(mode=None, installed=False, started=False)

        # Register event handlers
        self.framework.observe(self.on.install, self._on_install)
        self.framework.observe(self.on.config_changed, self._on_config_changed)
        self.framework.observe(self.on.upgrade_charm, self._on_config_changed)
        self.framework.observe(self.on.start, self._on_start)
        self.framework.observe(self.on.stop, self._on_stop)
        self.framework.observe(self.on.remove, self._on_remove)

    def _on_install(self, event):
        """Handle the install event."""
        self.unit.status = MaintenanceStatus("Installing webhook-relay")

        # Check if binaries are available
        webhook_relay_bin = Path(self.charm_dir) / "bin" / "webhook-relay"
        relayd_bin = Path(self.charm_dir) / "bin" / "relayd"

        if not webhook_relay_bin.exists() or not relayd_bin.exists():
            self.unit.status = BlockedStatus("Binaries not found in charm")
            logger.error("Required binaries not found in charm directory")
            return

        # Create necessary directories
        self._ensure_directories()

        self._stored.installed = True
        logger.info("webhook-relay installed successfully")

    def _on_config_changed(self, event):
        """Handle configuration changes."""
        if not self._stored.installed:
            event.defer()
            return

        self.unit.status = MaintenanceStatus("Configuring webhook-relay")

        mode = self.config["mode"]

        # Validate mode
        if mode not in MODE_COMPONENTS:
            self.unit.status = BlockedStatus(
                f"Invalid mode: {mode}. Must be 'server', 'client' or 'hybrid'"
            )
            return

        components = MODE_COMPONENTS[mode]

        # Validate every enabled component before touching any service
        if "client" in components and "server" in components:
            if self._client_targets_local_server():
                self.unit.status = BlockedStatus(
                    "Relay loop: client 'url' points at this unit's own server"
                )
                return
        if "server" in components and not self._configure_webhook_mode():
            return
        if "client" in components and not self._configure_relayd_mode():
            return

        self._migrate_legacy_service()
        for component in SERVICES:
            if component in components:
                self._write_service(component)
            else:
                self._remove_service(component)
        subprocess.run(["systemctl", "daemon-reload"], check=True)

        # Store the current mode
        self._stored.mode = mode

        # Open the server port so `juju expose` takes effect
        if "server" in components:
            self.unit.set_ports(int(self.config["port"]))
        else:
            self.unit.set_ports()

        # Apply the new configuration to services that should be running
        self._restart_service()

        self.unit.status = ActiveStatus(f"Ready in {mode} mode")

    def _on_start(self, event):
        """Handle the start event."""
        if not self._stored.installed:
            event.defer()
            return

        if not self._stored.mode:
            self.unit.status = BlockedStatus("Service not configured")
            return

        self.unit.status = MaintenanceStatus("Starting webhook-relay")

        if self._start_service():
            self._stored.started = True
            self.unit.status = ActiveStatus(f"Running in {self._stored.mode} mode")
        else:
            self.unit.status = BlockedStatus("Failed to start service")

    def _on_stop(self, event):
        """Handle the stop event."""
        self.unit.status = MaintenanceStatus("Stopping webhook-relay")
        self._stop_service()
        self._stored.started = False

    def _on_remove(self, event):
        """Handle the remove event."""
        self.unit.status = MaintenanceStatus("Removing webhook-relay")
        self._stop_service()
        self._cleanup()

    def _ensure_directories(self):
        """Ensure required directories exist."""
        dirs = [
            Path("/var/lib/webhook-relay"),
            Path("/var/lib/webhook-relay/secret"),
            Path("/var/lib/webhook-relay/pem"),
            Path("/var/lib/webhook-relay/auth"),
            Path("/var/log/webhook-relay"),
        ]
        for directory in dirs:
            directory.mkdir(parents=True, exist_ok=True, mode=0o755)

    def _validate_channel_id(self, channel_id: str) -> bool:
        """Validate that channel is a 40-character hexadecimal string (SHA1 format).

        Args:
            channel_id: The channel ID to validate

        Returns:
            True if valid, False otherwise
        """
        if not channel_id:
            return True  # Empty is valid (optional)

        # Must be exactly 40 characters and only contain hex digits (0-9, a-f, A-F)
        if len(channel_id) != 40:
            return False

        if not re.match(r"^[0-9a-fA-F]{40}$", channel_id):
            return False

        return True

    def _parse_basic_auth(self, auth_value: str, field_name: str):
        """Parse user:pass basic auth input from charm config.

        Returns:
            tuple(user, password) or None if input is empty/invalid.
        """
        value = (auth_value or "").strip()
        if not value:
            return None

        if ":" not in value:
            self.unit.status = BlockedStatus(
                f"Invalid {field_name}: must be in 'user:pass' format"
            )
            return None

        user, password = value.split(":", 1)
        if not user:
            self.unit.status = BlockedStatus(
                f"Invalid {field_name}: username must not be empty"
            )
            return None

        if any(ch.isspace() for ch in user) or any(ch.isspace() for ch in password):
            self.unit.status = BlockedStatus(
                f"Invalid {field_name}: whitespace is not allowed in user/pass"
            )
            return None

        return user, password

    def _configure_webhook_mode(self) -> bool:
        """Configure webhook server mode."""
        logger.info("Configuring webhook mode")

        # Validate all configured channels first
        for i in range(10):
            channel_id = self.config.get(f"channel{i}", "")
            if channel_id and not self._validate_channel_id(channel_id):
                self.unit.status = BlockedStatus(
                    f"Invalid channel{i}: must be 40-character hexadecimal (SHA1 format). "
                    f"Generate with: uuidgen | sha1sum | awk '{{print $1}}'"
                )
                logger.error(f"Invalid channel{i}: {channel_id}")
                return False

        # Write secret files (secret0-9) using channel as filename
        for i in range(10):
            channel_id = self.config.get(f"channel{i}", "")
            secret_value = self.config.get(f"secret{i}", "")

            # If channel is configured, use it as the filename
            if channel_id and secret_value:
                secret_file = Path("/var/lib/webhook-relay/secret") / channel_id
                secret_file.write_text(secret_value)
                secret_file.chmod(0o600)
                logger.info(
                    f"Wrote secret file for channel {i} (channel: {channel_id})"
                )
            elif secret_value:
                # Fallback to numeric filename if no channel specified
                secret_file = Path("/var/lib/webhook-relay/secret") / str(i)
                secret_file.write_text(secret_value)
                secret_file.chmod(0o600)
                logger.info(
                    f"Wrote secret file for channel {i} (no channel, using numeric)"
                )

        # Write public key files (key0-9) using channel as filename
        for i in range(10):
            channel_id = self.config.get(f"channel{i}", "")
            key_value = self.config.get(f"key{i}", "")

            # If channel is configured, use it as the filename
            if channel_id and key_value:
                key_file = Path("/var/lib/webhook-relay/pem") / channel_id
                key_file.write_text(key_value)
                key_file.chmod(0o644)
                logger.info(
                    f"Wrote public key file for channel {i} (channel: {channel_id})"
                )
            elif key_value:
                # Fallback to numeric filename if no channel specified
                key_file = Path("/var/lib/webhook-relay/pem") / str(i)
                key_file.write_text(key_value)
                key_file.chmod(0o644)
                logger.info(
                    f"Wrote public key file for channel {i} (no channel, using numeric)"
                )

        # Write SSE Basic Auth files (auth0-9) using channel as filename
        for i in range(10):
            channel_id = self.config.get(f"channel{i}", "")
            auth_value = self.config.get(f"auth{i}", "")

            if auth_value and not channel_id:
                self.unit.status = BlockedStatus(
                    f"Invalid auth{i}: channel{i} is required when auth{i} is set"
                )
                logger.error(
                    "auth%s configured without channel%s; refusing config", i, i
                )
                return False

            # If auth is configured for this channel, write base64(user:pass) token
            if channel_id and auth_value:
                parsed = self._parse_basic_auth(auth_value, f"auth{i}")
                if parsed is None:
                    logger.error("Invalid auth%s format", i)
                    return False

                user, password = parsed
                token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode(
                    "utf-8"
                )

                auth_file = Path("/var/lib/webhook-relay/auth") / channel_id
                auth_file.write_text(token)
                auth_file.chmod(0o600)
                logger.info(
                    "Wrote auth file for channel %s (channel: %s)", i, channel_id
                )
            elif channel_id:
                # auth unset for channel: remove managed auth file if it exists
                auth_file = Path("/var/lib/webhook-relay/auth") / channel_id
                if auth_file.exists():
                    auth_file.unlink()
                    logger.info(
                        "Removed auth file for channel %s (channel: %s)", i, channel_id
                    )

        return True

    def _configure_relayd_mode(self) -> bool:
        """Configure relay daemon (client) mode."""
        logger.info("Configuring relayd mode")

        # Validate required configuration
        url = self.config.get("url", "")
        if not url:
            self.unit.status = BlockedStatus("relayd mode requires 'url' configuration")
            return False

        # Validate optional client Basic Auth configuration
        client_auth = (self.config.get("auth", "") or "").strip()
        if client_auth and self._parse_basic_auth(client_auth, "auth") is None:
            logger.error("Invalid client auth format")
            return False

        # Validate optional client storage path
        store_path = (self.config.get("store", "") or "").strip()
        if store_path:
            if not Path(store_path).is_absolute():
                self.unit.status = BlockedStatus(
                    "client mode 'store' must be an absolute path (e.g. /srv/payload_rw)"
                )
                return False

            store_dir = Path(store_path)
            store_dir.mkdir(parents=True, exist_ok=True, mode=0o755)
            logger.info(f"Ensured client storage directory exists: {store_path}")

        # Write private key if provided
        key_value = self.config.get("key", "")
        if key_value:
            key_file = Path("/var/lib/webhook-relay/private_key.pem")
            key_file.write_text(key_value)
            key_file.chmod(0o600)
            logger.info("Wrote private key file")

        return True

    def _client_targets_local_server(self) -> bool:
        """Best-effort check that the client url points at this unit's server."""
        parsed = urlparse(self.config.get("url", "") or "")
        host = (parsed.hostname or "").lower()
        if not host:
            return False
        try:
            url_port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except ValueError:
            return False
        if url_port != int(self.config["port"]):
            return False

        bind = (self.config.get("host", "") or "").strip().lower()
        if bind in WILDCARD_HOSTS:
            return host in LOCAL_HOSTS or host == socket.gethostname().lower()
        return host == bind or (bind in LOCAL_HOSTS and host in LOCAL_HOSTS)

    def _service_file(self, name: str) -> Path:
        return Path(SYSTEMD_DIR) / f"{name}.service"

    def _write_service(self, component: str):
        """Write the systemd unit for a component."""
        if component == "server":
            content = self._generate_webhook_service()
        else:
            content = self._generate_relayd_service()
        self._service_file(SERVICES[component]).write_text(content)

    def _remove_service(self, component: str):
        """Stop and remove the systemd unit for a component."""
        name = SERVICES[component]
        subprocess.run(["systemctl", "stop", name], check=False)
        subprocess.run(["systemctl", "disable", name], check=False)
        service_file = self._service_file(name)
        if service_file.exists():
            service_file.unlink()

    def _migrate_legacy_service(self):
        """Replace the single webhook-relay.service of older charm revisions."""
        service_file = self._service_file(LEGACY_SERVICE)
        if not service_file.exists():
            return

        result = subprocess.run(
            ["systemctl", "is-active", LEGACY_SERVICE],
            capture_output=True,
            text=True,
        )
        if result.returncode == 0:
            self._stored.started = True
        subprocess.run(["systemctl", "stop", LEGACY_SERVICE], check=False)
        subprocess.run(["systemctl", "disable", LEGACY_SERVICE], check=False)
        service_file.unlink()
        logger.info("Migrated legacy %s.service", LEGACY_SERVICE)

    def _enabled_services(self):
        return [SERVICES[c] for c in MODE_COMPONENTS.get(self._stored.mode, ())]

    def _juju_proxy_env_vars(self) -> list[str]:
        """Collect non-empty Juju model proxy settings for outbound client calls."""
        proxy_vars = []
        for juju_var, env_name in JUJU_PROXY_ENV_MAP:
            value = (os.environ.get(juju_var, "") or "").strip()
            if value:
                proxy_vars.append(f"{env_name}={value}")
        return proxy_vars

    def _generate_webhook_service(self) -> str:
        """Generate systemd service file for webhook mode."""
        webhook_bin = Path(self.charm_dir) / "bin" / "webhook-relay"

        # Build environment variables
        env_vars = [
            f"HOST={self.config['host']}",
            f"PORT={self.config['port']}",
            f"AUTH_USER={self.config['auth-user']}",
            f"AUTH_PASS={self.config['auth-pass']}",
            f"APP_PUBLIC_PATH={self.config['public-path']}",
            f"APP_BASE_PATH={self.config['base-path']}",
            f"PING_INTERVAL_MS={self.config['ping-interval-ms']}",
            f"MAX_BODY_BYTES={self.config['max-body-bytes']}",
            "RUST_LOG=info",
        ]
        if self.config["max-connections"] > 0:
            env_vars.append(f"MAX_CONNECTIONS={self.config['max-connections']}")

        return f"""[Unit]
Description=Webhook Relay Server
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory=/var/lib/webhook-relay
Environment={" ".join([f'"{e}"' for e in env_vars])}
ExecStart={webhook_bin}
Restart=always
RestartSec=10
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
"""

    def _generate_relayd_service(self) -> str:
        """Generate systemd service file for relayd mode."""
        relayd_bin = Path(self.charm_dir) / "bin" / "relayd"
        url = self.config["url"]

        # Build command arguments
        cmd_args = [str(relayd_bin), url]

        # Add private key if configured
        if self.config.get("key"):
            cmd_args.append("/var/lib/webhook-relay/private_key.pem")
        else:
            cmd_args.append("/dev/null")

        # Add forward URL if configured
        forward_url = self.config.get("forward", "")
        if forward_url:
            cmd_args.append(forward_url)
            logger.info(f"Configured forwarding to: {forward_url}")

        store_path = (self.config.get("store", "") or "").strip()
        if store_path:
            cmd_args.extend(["--store", store_path])
            logger.info(f"Configured client storage path: {store_path}")

        client_auth = (self.config.get("auth", "") or "").strip()
        parsed_auth = self._parse_basic_auth(client_auth, "auth")
        if parsed_auth:
            user, password = parsed_auth
            cmd_args.extend(["--user", user, "--pass", password])
            logger.info("Configured SSE Basic Auth for relayd user '%s'", user)

        env_vars = ["RUST_LOG=info", *self._juju_proxy_env_vars()]

        return f"""[Unit]
Description=Webhook Relay Client (relayd)
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory=/var/lib/webhook-relay
Environment={" ".join([f'"{e}"' for e in env_vars])}
ExecStart={" ".join(cmd_args)}
Restart=always
RestartSec=10
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
"""

    def _start_service(self) -> bool:
        """Start the services for the configured mode."""
        try:
            for name in self._enabled_services():
                subprocess.run(["systemctl", "enable", name], check=True)
                subprocess.run(["systemctl", "start", name], check=True)
                logger.info("%s started successfully", name)
            return True
        except subprocess.CalledProcessError as e:
            logger.error(f"Failed to start service: {e}")
            return False

    def _stop_service(self):
        """Stop all webhook-relay services."""
        try:
            for name in [*SERVICES.values(), LEGACY_SERVICE]:
                subprocess.run(["systemctl", "stop", name], check=False)
                subprocess.run(["systemctl", "disable", name], check=False)
            logger.info("webhook-relay services stopped")
        except Exception as e:
            logger.error(f"Error stopping service: {e}")

    def _restart_service(self):
        """Restart enabled services once the unit has been started."""
        if not self._stored.started:
            return
        try:
            for name in self._enabled_services():
                subprocess.run(["systemctl", "enable", name], check=True)
                subprocess.run(["systemctl", "restart", name], check=True)
                logger.info("%s restarted", name)
        except Exception as e:
            logger.error(f"Error restarting service: {e}")

    def _cleanup(self):
        """Clean up resources."""
        removed = False
        for name in [*SERVICES.values(), LEGACY_SERVICE]:
            service_file = self._service_file(name)
            if service_file.exists():
                service_file.unlink()
                removed = True
        if removed:
            subprocess.run(["systemctl", "daemon-reload"], check=False)

        logger.info("Cleanup completed")


if __name__ == "__main__":
    main(WebhookRelayCharm)
