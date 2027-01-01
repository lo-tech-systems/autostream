# Monitor stream summaries and log rate limits

What the monitor logs when a stream ends, and how it limits repeated lines. The daemon is described on [The monitor](../architecture/monitor.md#what-it-reports).

Each stream that ends (the output idle for more than 1 s) is also summarised in one `[output] Stream ended after ... s` log line: the bytes lost (no reader, backlog overflow, write error, stranded at the end), underrun and ring-drop frames, stalls and live-clock wait timeouts. It is a warning if anything was lost, underran, was dropped or stalled, and a debug line otherwise, so a clean stream logs nothing at the default level.

A persistent fault would repeat a line every audio block or every watchdog pass, so those lines go through a keyed rate limit: the first call in a window (5 s to 60 s, by line) is written and later ones are only counted. The count is added to the next line for that key ("N more suppressed in S s") and reported when the window ends, and pending counts are flushed when the log level changes and at shutdown. This covers the FIFO open, pipe and write errors, ring-full and reader-stalled lines, live-clock wait timeouts, scheduling gaps, capture rate steps and mismatches, the rate detector's debug lines and the input watchdog's restarts.
