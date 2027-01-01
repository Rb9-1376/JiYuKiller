"""Fetch official .NET runtime NuGet packs for offline/self-contained builds.

Only build inputs are downloaded. Python's HTTPS stack is used because some
Windows hosts have a stale schannel proxy certificate that breaks NuGet CLI.
The published application itself never uses Python or NuGet.
"""
import pathlib
import sys
import time
import urllib.request

VERSION = "10.0.16"
PACKAGES = [
    "microsoft.net.illink.tasks",
    "microsoft.netcore.app.runtime.win-x64",
    "microsoft.windowsdesktop.app.runtime.win-x64",
    "microsoft.aspnetcore.app.runtime.win-x64",
    "microsoft.netcore.app.runtime.win-x86",
    "microsoft.netcore.app.host.win-x86",
    "microsoft.windowsdesktop.app.runtime.win-x86",
    "microsoft.aspnetcore.app.runtime.win-x86",
]

out = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path(".tmp/nuget-local")
out.mkdir(parents=True, exist_ok=True)
for package in PACKAGES:
    filename = f"{package}.{VERSION}.nupkg"
    url = f"https://api.nuget.org/v3-flatcontainer/{package}/{VERSION}/{filename}"
    dest = out / filename
    if dest.exists() and dest.stat().st_size > 1000:
        print("cached", filename, dest.stat().st_size, flush=True)
        continue
    for attempt in range(4):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=60) as response:
                with dest.open("wb") as stream:
                    while True:
                        chunk = response.read(1024 * 1024)
                        if not chunk:
                            break
                        stream.write(chunk)
            print("downloaded", filename, dest.stat().st_size, flush=True)
            break
        except Exception as error:
            print("retry", filename, attempt + 1, repr(error), flush=True)
            time.sleep(1)
    else:
        raise SystemExit("cannot download " + filename)
