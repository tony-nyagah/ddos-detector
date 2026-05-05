import logging
import subprocess

logger = logging.getLogger(__name__)

# nftables resource names used across all methods
TABLE_NAME = "ddos_filter"
CHAIN_NAME = "input"
SET_NAME = "blackhole"


class Firewall:
    """Manages nftables rules for banning/unbanning IPs."""

    def __init__(self):
        # Track banned IPs in Python so we don't duplicate nft commands
        self._banned_ips: set[str] = set()

    def setup(self):
        """Create the nftables table, chain, set, and drop rule."""
        commands = [
            # 1. Create the inet table (handles IPv4 and IPv6)
            ["sudo", "nft", "add", "table", "inet", TABLE_NAME],
            # 2. Create the input chain with priority -1 (runs before other chains)
            [
                "sudo",
                "nft",
                "add",
                "chain",
                "inet",
                TABLE_NAME,
                CHAIN_NAME,
                "{ type filter hook input priority -1 ; policy accept ; }",
            ],
            # 3. Create the blackhole set for storing banned IPv4 addresses
            [
                "sudo",
                "nft",
                "add",
                "set",
                "inet",
                TABLE_NAME,
                SET_NAME,
                "{ type ipv4_addr ; }",
            ],
            # 4. Add a rule: drop any packet whose source IP is in the blackhole set
            [
                "sudo",
                "nft",
                "add",
                "rule",
                "inet",
                TABLE_NAME,
                CHAIN_NAME,
                "ip",
                "saddr",
                f"@{SET_NAME}",
                "drop",
            ],
        ]
        for cmd in commands:
            result = subprocess.run(cmd, capture_output=True, text=True)
            if result.returncode != 0:
                logger.warning(
                    "nft command failed: %s | %s",
                    " ".join(cmd),
                    result.stderr.strip(),
                )

    def ban_ip(self, ip: str):
        """Add an IP to the nftables blackhole set."""
        # Skip if already banned to avoid duplicate nft commands
        if ip in self._banned_ips:
            return
        cmd = [
            "sudo",
            "nft",
            "add",
            "element",
            "inet",
            TABLE_NAME,
            SET_NAME,
            "{",
            ip,
            "}",
        ]
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode == 0:
            self._banned_ips.add(ip)
            logger.info("BANNED IP: %s", ip)
        else:
            logger.error("Failed to ban %s: %s", ip, result.stderr.strip())

    def unban_ip(self, ip: str):
        """Remove an IP from the nftables blackhole set."""
        # Skip if not currently banned
        if ip not in self._banned_ips:
            return
        cmd = [
            "sudo",
            "nft",
            "delete",
            "element",
            "inet",
            TABLE_NAME,
            SET_NAME,
            "{",
            ip,
            "}",
        ]
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode == 0:
            self._banned_ips.discard(ip)
            logger.info("UNBANNED IP: %s", ip)
        else:
            logger.error("Failed to unban %s: %s", ip, result.stderr.strip())

    def teardown(self):
        """Remove the nftables table and all its contents."""
        cmd = ["sudo", "nft", "delete", "table", "inet", TABLE_NAME]
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode != 0:
            logger.warning("nft teardown failed: %s", result.stderr.strip())
        self._banned_ips.clear()

    def is_banned(self, ip: str) -> bool:
        """Check if an IP is currently banned."""
        return ip in self._banned_ips

    def list_banned(self) -> set[str]:
        """Return the set of currently banned IPs."""
        return self._banned_ips.copy()
