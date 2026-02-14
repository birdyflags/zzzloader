import os
import sys
import json
import requests
import discord
from discord import app_commands
from discord.ext import commands
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config import Config
from server.crypto import hash_hwid

Config.validate(require_bot=True)


# the admin auth token for server api calls
ADMIN_TOKEN = hash_hwid(Config.AES_KEY)
API = Config.API_BASE_URL.rstrip("/")
HEADERS = {
    "Authorization": f"Bearer {ADMIN_TOKEN}",
    "Content-Type": "application/json"
}


intents = discord.Intents.default()
bot = commands.Bot(command_prefix="!", intents=intents)


def is_owner():
    """Only whitelisted user IDs from OWNER_IDS can run admin commands."""
    async def predicate(interaction: discord.Interaction) -> bool:
        if interaction.user.id in Config.OWNER_IDS:
            return True
        await interaction.response.send_message(
            "You dont have permission to use this command.", ephemeral=True
        )
        return False
    return app_commands.check(predicate)


def api_post(endpoint: str, data: dict = None) -> dict | None:
    try:
        resp = requests.post(f"{API}{endpoint}", headers=HEADERS, json=data or {}, timeout=10)
        return {"status": resp.status_code, "data": resp.json()}
    except Exception as e:
        return None


def api_get(endpoint: str, params: dict = None) -> dict | None:
    try:
        resp = requests.get(f"{API}{endpoint}", headers=HEADERS, params=params or {}, timeout=10)
        return {"status": resp.status_code, "data": resp.json()}
    except Exception:
        return None


# ---- panel command ----

@bot.tree.command(name="panel", description="Deploy the key system info panel")
@is_owner()
async def panel(interaction: discord.Interaction):
    embed = discord.Embed(
        title="Key System",
        description="Follow the steps below to activate your license and access the script.",
        color=0x2F3136,
        timestamp=datetime.now(timezone.utc)
    )

    embed.add_field(
        name="Step 1 - Get a Key",
        value=(
            "Purchase a license key from an authorized reseller or "
            "claim one from a giveaway. Keys look like:\n"
            "```SL-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX```"
        ),
        inline=False
    )

    embed.add_field(
        name="Step 2 - Download the Loader",
        value=(
            "Download the latest loader from the releases channel. "
            "Make sure you grab the right version for your OS."
        ),
        inline=False
    )

    embed.add_field(
        name="Step 3 - Run & Redeem",
        value=(
            "Launch the loader and paste your key when prompted. "
            "The key gets bound to your hardware on first use, so "
            "make sure youre on the right machine.\n\n"
            "After redemption the loader saves your session locally. "
            "You wont need to re-enter the key unless you switch devices."
        ),
        inline=False
    )

    embed.add_field(
        name="Step 4 - Enjoy",
        value=(
            "Once authenticated, the script loads automatically. "
            "The loader checks your session on every launch so keep "
            "your key safe and dont share it."
        ),
        inline=False
    )

    embed.add_field(
        name="Troubleshooting",
        value=(
            "**Key invalid?** Double-check for typos. Keys are case-insensitive.\n"
            "**HWID mismatch?** Your key is locked to one device. Open a ticket if you need a reset.\n"
            "**Expired?** Keys have a set duration. Contact a reseller for renewal.\n"
            "**Loader wont start?** Disable your antivirus temporarily -- it sometimes flags the loader."
        ),
        inline=False
    )

    embed.set_footer(text="Secure Loader v1.0")

    await interaction.response.send_message(embed=embed)


# ---- key generation ----

@bot.tree.command(name="genkey", description="Generate license keys")
@app_commands.describe(
    count="Number of keys to generate (1-50)",
    duration="Duration in hours (default 720 = 30 days)",
    note="Optional note for tracking"
)
@is_owner()
async def genkey(
    interaction: discord.Interaction,
    count: int = 1,
    duration: int = 720,
    note: str = ""
):
    if count < 1 or count > 50:
        await interaction.response.send_message("Count must be between 1 and 50.", ephemeral=True)
        return

    await interaction.response.defer(ephemeral=True)

    result = api_post("/api/v1/admin/generate", {
        "count": count,
        "duration_hours": duration,
        "note": note,
        "created_by": str(interaction.user.id)
    })

    if not result or result["status"] != 201:
        await interaction.followup.send("Failed to generate keys. Check server logs.", ephemeral=True)
        return

    keys = result["data"]["keys"]

    if count <= 10:
        key_list = "\n".join(f"`{k['key']}`" for k in keys)
        embed = discord.Embed(
            title=f"Generated {count} Key{'s' if count > 1 else ''}",
            description=key_list,
            color=0x57F287,
            timestamp=datetime.now(timezone.utc)
        )
        embed.add_field(
            name="Duration",
            value=f"{duration} hours ({duration // 24} days)",
            inline=True
        )
        if note:
            embed.add_field(name="Note", value=note, inline=True)
        await interaction.followup.send(embed=embed, ephemeral=True)
    else:
        # too many to show in an embed, send as file
        lines = [k["key"] for k in keys]
        content = "\n".join(lines)
        file = discord.File(
            fp=__import__("io").BytesIO(content.encode()),
            filename="keys.txt"
        )
        await interaction.followup.send(
            f"Generated {count} keys ({duration}h each).",
            file=file, ephemeral=True
        )


# ---- key revocation ----

@bot.tree.command(name="revoke", description="Revoke a license key")
@app_commands.describe(key="The key to revoke")
@is_owner()
async def revoke(interaction: discord.Interaction, key: str):
    await interaction.response.defer(ephemeral=True)

    result = api_post("/api/v1/admin/revoke", {"key": key.strip().upper()})

    if not result:
        await interaction.followup.send("Could not reach the server.", ephemeral=True)
        return

    if result["status"] == 200:
        await interaction.followup.send(f"Key `{key.upper()}` has been revoked.", ephemeral=True)
    else:
        await interaction.followup.send(f"Key not found or already revoked.", ephemeral=True)


# ---- key list ----

@bot.tree.command(name="keys", description="List recent license keys")
@app_commands.describe(limit="Number of keys to show (default 10)")
@is_owner()
async def list_keys(interaction: discord.Interaction, limit: int = 10):
    await interaction.response.defer(ephemeral=True)

    result = api_get("/api/v1/admin/keys", {"limit": min(limit, 25)})

    if not result or result["status"] != 200:
        await interaction.followup.send("Failed to fetch keys.", ephemeral=True)
        return

    keys = result["data"]["keys"]
    active = result["data"]["active_count"]

    if not keys:
        await interaction.followup.send("No keys found.", ephemeral=True)
        return

    lines = []
    for k in keys:
        status = "active" if k["redeemed"] and k["expires_at"] > int(__import__("time").time()) else \
                 "expired" if k["expires_at"] <= int(__import__("time").time()) else \
                 "unused"
        lines.append(f"`{k['key']}` - {status}")

    embed = discord.Embed(
        title="License Keys",
        description="\n".join(lines),
        color=0x5865F2,
        timestamp=datetime.now(timezone.utc)
    )
    embed.set_footer(text=f"{active} active keys total")

    await interaction.followup.send(embed=embed, ephemeral=True)


# ---- logs ----

@bot.tree.command(name="logs", description="View recent auth logs")
@app_commands.describe(limit="Number of log entries (default 15)")
@is_owner()
async def logs(interaction: discord.Interaction, limit: int = 15):
    await interaction.response.defer(ephemeral=True)

    result = api_get("/api/v1/admin/logs", {"limit": min(limit, 30)})

    if not result or result["status"] != 200:
        await interaction.followup.send("Failed to fetch logs.", ephemeral=True)
        return

    entries = result["data"]["logs"]
    if not entries:
        await interaction.followup.send("No log entries.", ephemeral=True)
        return

    lines = []
    for entry in entries:
        ts = datetime.fromtimestamp(entry["timestamp"], tz=timezone.utc).strftime("%m/%d %H:%M")
        ip = entry.get("ip_addr", "?")
        lines.append(f"`{ts}` | {entry['action']} | {entry['status']} | {ip}")

    embed = discord.Embed(
        title="Auth Logs",
        description="\n".join(lines[:20]),
        color=0xFEE75C,
        timestamp=datetime.now(timezone.utc)
    )

    await interaction.followup.send(embed=embed, ephemeral=True)


# ---- stats ----

@bot.tree.command(name="stats", description="Key system statistics")
@is_owner()
async def stats(interaction: discord.Interaction):
    await interaction.response.defer(ephemeral=True)

    keys_result = api_get("/api/v1/admin/keys", {"limit": 200})

    if not keys_result or keys_result["status"] != 200:
        await interaction.followup.send("Failed to fetch stats.", ephemeral=True)
        return

    import time as _time
    now = int(_time.time())
    all_keys = keys_result["data"]["keys"]
    total = len(all_keys)
    active = sum(1 for k in all_keys if k["redeemed"] and k["expires_at"] > now)
    unused = sum(1 for k in all_keys if not k["redeemed"] and k["expires_at"] > now)
    expired = sum(1 for k in all_keys if k["expires_at"] <= now)

    embed = discord.Embed(
        title="Key System Stats",
        color=0xEB459E,
        timestamp=datetime.now(timezone.utc)
    )
    embed.add_field(name="Total Keys", value=str(total), inline=True)
    embed.add_field(name="Active", value=str(active), inline=True)
    embed.add_field(name="Unused", value=str(unused), inline=True)
    embed.add_field(name="Expired", value=str(expired), inline=True)

    await interaction.followup.send(embed=embed, ephemeral=True)


# ---- bot lifecycle ----

@bot.event
async def on_ready():
    print(f"[bot] logged in as {bot.user} ({bot.user.id})")
    try:
        if Config.GUILD_ID:
            guild = discord.Object(id=Config.GUILD_ID)
            bot.tree.copy_global_to(guild=guild)
            synced = await bot.tree.sync(guild=guild)
        else:
            synced = await bot.tree.sync()
        print(f"[bot] synced {len(synced)} commands")
    except Exception as e:
        print(f"[bot] failed to sync commands: {e}")


def run():
    bot.run(Config.BOT_TOKEN)


if __name__ == "__main__":
    run()
