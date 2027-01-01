# Storage guard tiers

The free-space tiers of the storage guard and what each one cleans up. Where the guard sits is on [The appliance platform](../architecture/platform.md#storage-logs-and-card-care).

The storage guard's tiers. A tier applies when free space, the free percentage or free inodes falls below its threshold:

| Tier | Entered below | Cleanup added at this tier |
|---|---|---|
| normal | none of the thresholds below | none |
| warning | 1GiB, 15% free or 10% free inodes | logrotate, `apt autoclean`, journal vacuum, temporary-file cleanup |
| critical | 512MiB, 8% or 5% inodes | `apt clean`, then crash and core dumps older than 7 days, then rotated log archives older than 7 days (the newest is kept) |
| emergency | 128MiB, 3% or 1% inodes | a harder journal vacuum, then the remaining log archives, the newest included |

The guard re-measures between steps and stops once enough space is back. It lowers the log level to `info` at warning, and to `warning` at critical or emergency or when the card's remaining endurance is under 20%, and restores the earlier level when the condition clears. Its own state is in `/var/lib/autostream/storage-guard.json`. The levels and their automatic expiry are on [Log level API](../LOG-LEVEL-API.md#automatic-log-level-expiry).
