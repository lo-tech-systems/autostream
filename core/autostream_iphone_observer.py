from dataclasses import dataclass


@dataclass
class IPhoneObserver:
    title: str = ""
    artist: str = ""
    album: str = ""
    artwork: object = None
    position_s: float = 0.0
    length_s: float = 0.0
    rate: float = 1.0
    anchor_at: float = 0.0
    metadata_publishes: int = 0
    repeated_metadata: int = 0

    def metadata(self, title, artist, album, artwork):
        if (title, artist, album, artwork) == \
                (self.title, self.artist, self.album, self.artwork) \
                and self.metadata_publishes:
            self.repeated_metadata += 1
        self.metadata_publishes += 1
        self.title, self.artist, self.album, self.artwork = title, artist, album, artwork

    def progress(self, position_s, length_s, held, at):
        if held and self.rate == 0.0:
            return
        self.position_s = float(position_s)
        self.length_s = float(length_s)
        self.rate = 0.0 if held else 1.0
        self.anchor_at = float(at)

    def hold(self, at):
        self.position_s = self.view(at)["elapsed_s"]
        self.rate = 0.0
        self.anchor_at = float(at)

    def resume(self, at):
        self.rate = 1.0
        self.anchor_at = float(at)

    def view(self, at):
        elapsed = self.position_s + self.rate * max(0.0, float(at) - self.anchor_at)
        return {
            "title": self.title, "artist": self.artist, "album": self.album,
            "artwork": self.artwork, "elapsed_s": min(elapsed, self.length_s),
            "length_s": self.length_s, "rate": self.rate,
            "playing": self.rate > 0,
        }

    def mismatches(self, dvr, at):
        view = self.view(at)
        found = []
        if bool(dvr.get("paused")) == view["playing"]:
            found.append("playing_state")
        if abs(view["elapsed_s"] - float(dvr.get("track_position_s", view["elapsed_s"]))) > 2.0:
            found.append("elapsed_anchor")
        if dvr.get("title") and view["title"] != dvr["title"]:
            found.append("title")
        if dvr.get("artwork") and view["artwork"] != dvr["artwork"]:
            found.append("artwork")
        if self.repeated_metadata:
            found.append("repeated_metadata")
        return found
