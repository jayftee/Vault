"""Interactive sample script aligned with Vault.Client.DotNetExample behavior."""

from __future__ import annotations

import json
from pathlib import Path
import sys

from vault.client import VaultClientOptions, VaultConfig, VaultConfigManager
from vault.client.secret_value import SelfDestructSecret

BASE_DIR = Path(__file__).resolve().parent
TEMPLATE_NAME = "bench-vault.json.tmpl"


def build_manager() -> VaultConfigManager:
    """Build manager using local sample config folder defaults."""
    return VaultConfigManager(
        VaultClientOptions(
            config_directory=BASE_DIR / "config",
            rest_api_base_url="https://c-goa-apm-13224.goa.ds.gov.ab.ca/vault",
            verify_ssl=False,  # Set to False to disable SSL certificate verification for development
        ),
    )


def load_template_keys(template_path: Path) -> list[str]:
    """Load and sort top-level keys from template file."""
    if not template_path.is_file():
        raise FileNotFoundError(f"Template file not found: {template_path}")

    loaded = json.loads(template_path.read_text(encoding="utf-8"))
    if not isinstance(loaded, dict):
        raise ValueError("Template root must be a JSON object")

    return sorted((key for key in loaded if not key.startswith("_")), key=str.casefold)


def format_value(value: object) -> str:
    """Format result similarly to the .NET example."""
    if isinstance(value, SelfDestructSecret):
        decoded: str | None = None

        def _decode(view: memoryview) -> None:
            nonlocal decoded
            decoded = view.tobytes().decode("utf-8")

        value.consume_bytes(_decode)
        return decoded or "(null)"

    if value is None:
        return "(null)"

    if isinstance(value, (dict, list, bool, int, float)):
        return json.dumps(value, ensure_ascii=False)

    return str(value)


def run_loop(config: VaultConfig, keys: list[str]) -> int:
    """Run the interactive prompt loop."""
    key_set = {k.casefold(): k for k in keys}

    print("Type 'list' to get a list of available properties, Type 'quit' to exit.\n")

    while True:
        print("Which config property do you want to get the value for")
        print("? ", end="")
        try:
            raw_input = input()
        except EOFError:
            break
        except KeyboardInterrupt:
            print()
            break

        value = raw_input.strip()
        if not value:
            continue

        lowered = value.casefold()
        if lowered == "quit":
            print("Goodbye.")
            break

        if lowered == "list":
            for key in keys:
                print(key)

            print()
            continue

        if lowered not in key_set:
            print(f"Property '{value}' does not exist.\n")
            continue

        resolved_key = key_set[lowered]
        try:
            result = config.get_value(resolved_key)
            print(f"[{resolved_key}] = [{format_value(result)}]")
        except Exception as exc:
            print(f"Error resolving '{resolved_key}': {exc}", file=sys.stderr)

        print()

    return 0


def main() -> int:
    """Program entry point."""
    try:
        manager = build_manager()
        template_path = (BASE_DIR / "config" / TEMPLATE_NAME).resolve()
        keys = load_template_keys(template_path)
        if not keys:
            print(f"No properties found in template: {template_path}", file=sys.stderr)
            return 1

        config = manager.get_config(TEMPLATE_NAME)

        print("Vault.Client.PythonExample")
        print(f"  Template  : {template_path}")
        print(f"  Properties: {len(keys)}")
        print()

        return run_loop(config, keys)
    except Exception as exc:
        print(f"Fatal error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
