"""
Anti-nuke bot (discord.py 2.x)

Watches the audit log for bursts of destructive actions (bans, kicks, channel/role deletes, webhook
creation) and stops a compromised account or a malicious bot before it can do real damage: it strips the
actor's roles, bans them if they aren't staff, and alerts a log channel. Trusted members (owner, whitelisted
roles/users, and the bot itself) are never touched.

  /antinuke setup       - pick the alert/log channel (admin)
  /antinuke whitelist   - exempt a trusted role or member from all checks (admin)
  /antinuke unwhitelist - remove an exemption (admin)
  /antinuke threshold   - how many actions in how many seconds counts as a raid (admin)
  /antinuke status      - show current settings and whitelist

Limits (read this)
  * This bot can only act as fast as Discord's audit log updates, and it can only punish members whose
    highest role is below the bot's — move the bot's role near the top of the role list.
  * It cannot stop someone with a higher role, and it cannot undo deleted channels/roles automatically;
    it focuses on stopping the actor quickly and alerting you so you can restore from a backup if you have one.
  * This is a safety net, not a replacement for only giving trusted people Administrator / Manage Server.

Setup
  1. pip install -U discord.py
  2. Discord Developer Portal -> Bot -> turn ON "Server Members Intent".
  3. Invite the bot with scopes  bot  and  applications.commands  and permissions:
     Administrator is simplest (an anti-nuke bot needs to out-rank and override almost everything),
     or at minimum: View Audit Log, Ban Members, Kick Members, Manage Roles, Manage Webhooks,
     View Channels, Send Messages, Embed Links.
  4. In Server Settings -> Roles, drag the bot's role ABOVE every role you don't fully trust.
  5. Set DISCORD_TOKEN and run:  python antinuke_bot.py
Railway: set CONFIG_PATH=/data/antinuke_data.json and add a Volume mounted at /data.
"""
import json
import os
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Optional

import discord
from discord import app_commands
from discord.ext import commands

TOKEN = os.getenv("DISCORD_TOKEN")
DATA_FILE = Path(os.getenv("CONFIG_PATH") or Path(__file__).with_name("antinuke_data.json"))

# actions we watch, and a sensible default limit for each (count, seconds)
WATCHED = {
    discord.AuditLogAction.ban: ("member bans", 3, 20),
    discord.AuditLogAction.kick: ("member kicks", 3, 20),
    discord.AuditLogAction.channel_delete: ("channel deletions", 2, 20),
    discord.AuditLogAction.role_delete: ("role deletions", 2, 20),
    discord.AuditLogAction.webhook_create: ("webhook creations", 2, 20),
}

intents = discord.Intents.default()
intents.members = True
bot = commands.Bot(command_prefix="!", intents=intents)

recent: dict[int, dict[int, deque]] = defaultdict(lambda: defaultdict(deque))  # guild -> user -> timestamps
punished: dict[int, set[int]] = defaultdict(set)  # guild -> user ids already handled this incident


# ---------- storage ----------
def load() -> dict:
    try:
        return json.loads(DATA_FILE.read_text())
    except (OSError, ValueError):
        return {}


def save(d: dict) -> None:
    DATA_FILE.parent.mkdir(parents=True, exist_ok=True)
    DATA_FILE.write_text(json.dumps(d, indent=2))


def gconf(guild_id: int) -> dict:
    d = load()
    g = d.setdefault(str(guild_id), {"log_channel": None, "whitelist_roles": [], "whitelist_users": [],
                                     "threshold": {}})
    return d, g


def is_exempt(guild: discord.Guild, g: dict, member: discord.Member) -> bool:
    if member.id == guild.owner_id or member.id == bot.user.id:
        return True
    if member.id in g["whitelist_users"]:
        return True
    return any(r.id in g["whitelist_roles"] for r in member.roles)


async def log(guild: discord.Guild, g: dict, text: str, color=discord.Color.red()):
    ch = guild.get_channel(g["log_channel"]) if g.get("log_channel") else None
    if ch is None:
        return
    try:
        await ch.send(embed=discord.Embed(description=text, color=color, timestamp=discord.utils.utcnow()))
    except discord.Forbidden:
        pass


async def quarantine(guild: discord.Guild, g: dict, actor: discord.Member, reason: str):
    """Strip roles and ban, so a compromised account/bot can't keep acting while staff investigate."""
    me = guild.me
    if actor.top_role >= me.top_role or actor.id == guild.owner_id:
        await log(guild, g, f"🚨 **{actor}** triggered anti-nuke ({reason}) but outranks me or is the owner — "
                            "I can't act on them. Check this immediately.")
        return
    try:
        await actor.edit(roles=[], reason=f"Anti-nuke: {reason}")
    except discord.Forbidden:
        pass
    try:
        await guild.ban(actor, reason=f"Anti-nuke: {reason}", delete_message_seconds=0)
        await log(guild, g, f"🚨 **{actor}** ({actor.id}) was banned and stripped of roles — {reason}.")
    except discord.Forbidden:
        await log(guild, g, f"🚨 **{actor}** ({actor.id}) triggered anti-nuke ({reason}) and had roles removed, "
                            "but I couldn't ban them (missing permission or they outrank me).")


# ---------- events ----------
@bot.event
async def setup_hook():
    await bot.tree.sync()


@bot.event
async def on_ready():
    print(f"Logged in as {bot.user}, watching {len(bot.guilds)} server(s)")


@bot.event
async def on_audit_log_entry_create(entry: discord.AuditLogEntry):
    if entry.action not in WATCHED:
        return
    guild = entry.guild
    actor = guild.get_member(entry.user_id) if entry.user_id else None
    if actor is None or actor.bot and actor.id == bot.user.id:
        return

    d, g = gconf(guild.id)
    if is_exempt(guild, g, actor):
        return

    label, default_count, default_secs = WATCHED[entry.action]
    count, secs = g["threshold"].get(entry.action.name, (default_count, default_secs))
    now = time.time()
    dq = recent[guild.id][actor.id]
    dq.append(now)
    while dq and now - dq[0] > secs:
        dq.popleft()

    if len(dq) >= count and actor.id not in punished[guild.id]:
        punished[guild.id].add(actor.id)
        await quarantine(guild, g, actor, f"{len(dq)} {label} in under {secs}s")


@bot.event
async def on_member_update(before: discord.Member, after: discord.Member):
    # if someone we quarantined somehow gets roles back (e.g. a second compromised account), clear the flag
    # once they're clean again so a genuine future incident can still trigger
    if not after.roles or set(after.roles) == {after.guild.default_role}:
        punished[after.guild.id].discard(after.id)


@bot.tree.error
async def on_app_error(interaction: discord.Interaction, error: app_commands.AppCommandError):
    msg = "You don't have permission to do that." if isinstance(error, app_commands.MissingPermissions) \
        else f"Something went wrong: {error}"
    if interaction.response.is_done():
        await interaction.followup.send(msg, ephemeral=True)
    else:
        await interaction.response.send_message(msg, ephemeral=True)


# ---------- commands ----------
group = app_commands.Group(name="antinuke", description="Anti-nuke protection settings", guild_only=True)


@group.command(name="setup", description="Set the channel for anti-nuke alerts")
@app_commands.checks.has_permissions(administrator=True)
@app_commands.describe(channel="Where alerts are posted")
async def setup_cmd(interaction: discord.Interaction, channel: discord.TextChannel):
    d, g = gconf(interaction.guild_id)
    g["log_channel"] = channel.id
    save(d)
    await interaction.response.send_message(f"Anti-nuke alerts will go to {channel.mention}.", ephemeral=True)


@group.command(name="whitelist", description="Exempt a role or member from anti-nuke checks")
@app_commands.checks.has_permissions(administrator=True)
@app_commands.describe(role="A trusted role (optional)", member="A trusted member (optional)")
async def whitelist_cmd(interaction: discord.Interaction, role: Optional[discord.Role] = None,
                        member: Optional[discord.Member] = None):
    if not role and not member:
        return await interaction.response.send_message("Give a role or a member to whitelist.", ephemeral=True)
    d, g = gconf(interaction.guild_id)
    if role and role.id not in g["whitelist_roles"]:
        g["whitelist_roles"].append(role.id)
    if member and member.id not in g["whitelist_users"]:
        g["whitelist_users"].append(member.id)
    save(d)
    await interaction.response.send_message("Whitelisted.", ephemeral=True)


@group.command(name="unwhitelist", description="Remove a whitelist exemption")
@app_commands.checks.has_permissions(administrator=True)
@app_commands.describe(role="Role to remove (optional)", member="Member to remove (optional)")
async def unwhitelist_cmd(interaction: discord.Interaction, role: Optional[discord.Role] = None,
                          member: Optional[discord.Member] = None):
    d, g = gconf(interaction.guild_id)
    if role:
        g["whitelist_roles"] = [r for r in g["whitelist_roles"] if r != role.id]
    if member:
        g["whitelist_users"] = [u for u in g["whitelist_users"] if u != member.id]
    save(d)
    await interaction.response.send_message("Updated.", ephemeral=True)


@group.command(name="threshold", description="Set how many actions in how many seconds counts as a raid")
@app_commands.checks.has_permissions(administrator=True)
@app_commands.choices(action=[app_commands.Choice(name=label, value=act.name) for act, (label, _, _) in WATCHED.items()])
@app_commands.describe(count="Number of actions", seconds="Time window in seconds")
async def threshold_cmd(interaction: discord.Interaction, action: str, count: int, seconds: int):
    d, g = gconf(interaction.guild_id)
    g["threshold"][action] = [count, seconds]
    save(d)
    await interaction.response.send_message(f"**{action}**: {count} in {seconds}s now triggers anti-nuke.",
                                            ephemeral=True)


@group.command(name="status", description="Show current anti-nuke settings")
@app_commands.checks.has_permissions(administrator=True)
async def status_cmd(interaction: discord.Interaction):
    _, g = gconf(interaction.guild_id)
    guild = interaction.guild
    embed = discord.Embed(title="Anti-nuke status", color=discord.Color.blurple())
    ch = guild.get_channel(g["log_channel"]) if g.get("log_channel") else None
    embed.add_field(name="Alert channel", value=ch.mention if ch else "Not set — run /antinuke setup", inline=False)
    roles = ", ".join(guild.get_role(r).mention for r in g["whitelist_roles"] if guild.get_role(r)) or "None"
    users = ", ".join(f"<@{u}>" for u in g["whitelist_users"]) or "None"
    embed.add_field(name="Whitelisted roles", value=roles, inline=False)
    embed.add_field(name="Whitelisted members", value=users, inline=False)
    lines = []
    for act, (label, dc, ds) in WATCHED.items():
        c, s = g["threshold"].get(act.name, (dc, ds))
        lines.append(f"{label}: {c} in {s}s")
    embed.add_field(name="Thresholds", value="\n".join(lines), inline=False)
    my_pos = guild.me.top_role.position
    below = [r for r in guild.roles if r.position > my_pos and r != guild.default_role]
    if below:
        embed.add_field(name="⚠️ Warning", value=f"My role is below: {', '.join(r.mention for r in below[:10])}. "
                                                   "I can't act on members with those roles. Move my role higher.",
                        inline=False)
    await interaction.response.send_message(embed=embed, ephemeral=True)


bot.tree.add_command(group)

if __name__ == "__main__":
    if not TOKEN:
        raise SystemExit("Set the DISCORD_TOKEN environment variable first.")
    bot.run(TOKEN)
