"""
Quick setup script that generates encryption keys and creates
a .env file from the template if one doesnt already exist.
Run this once after cloning the repo.
"""

import os
import shutil


def main():
    base = os.path.dirname(os.path.abspath(__file__))
    env_path = os.path.join(base, ".env")
    example_path = os.path.join(base, ".env.example")

    if os.path.exists(env_path):
        print("[*] .env already exists, skipping creation")
        print("[*] To regenerate, delete .env and run this again")
        return

    print("[*] Generating encryption keys...")
    aes_key = os.urandom(32).hex()
    aes_iv = os.urandom(16).hex()

    print(f"[+] AES_KEY: {aes_key}")
    print(f"[+] AES_IV:  {aes_iv}")

    shutil.copy(example_path, env_path)

    with open(env_path, "r") as f:
        content = f.read()

    content = content.replace("your_64_char_hex_string_here", aes_key)
    content = content.replace("your_32_char_hex_string_here", aes_iv)

    with open(env_path, "w") as f:
        f.write(content)

    print()
    print("[+] .env file created with fresh keys")
    print("[!] You still need to fill in:")
    print("    - DISCORD_BOT_TOKEN")
    print("    - DISCORD_GUILD_ID")
    print("    - OWNER_IDS (comma-separated discord user IDs)")
    print()
    print("[*] After that, start the server and bot:")
    print("    python run_server.py")
    print("    python run_bot.py")


if __name__ == "__main__":
    main()
