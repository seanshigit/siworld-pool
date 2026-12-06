"""Launch the packaged SIWORLD miner with its public testnet defaults."""
import os
from pathlib import Path
import sys


def main():
    if sys.version_info < (3, 11):
        raise SystemExit("Install Python 3.11 or newer to run the SIWORLD pool miner.")
    if len(sys.argv) == 1 or sys.argv[1] in ("-h", "--help"):
        name = "start.cmd" if os.name == "nt" else "./start.sh"
        print(f"Usage: {name} SIVF1_ADDRESS [--status] [--fast-threads N] [--once]")
        return 2 if len(sys.argv) == 1 else 0

    from mine import main as mine_main

    address, *options = sys.argv[1:]
    suffix = ".exe" if os.name == "nt" else ""
    executable = Path(__file__).resolve().with_name("siworld-pool-hash" + suffix)
    sys.argv[1:] = [
        "--url", "https://siworld-pool.192-238-240-212.sslip.io",
        "--address", address,
        "--network", "d38a665e4751c7cb6153ad56df86426303121524edca5158b8d60b4fc53b638f",
        "--genesis", "38a0af36230754d4b5802e1743da29e4fe8cddec4dc252c0c4cb2307d74c8068",
        "--hash-cli", str(executable),
        *options,
    ]
    return mine_main()


if __name__ == "__main__":
    sys.exit(main())
