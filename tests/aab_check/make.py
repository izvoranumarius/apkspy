"""Builds an Android App Bundle from a real APK with the SDK's own aapt2: `aapt2 convert --output-format proto`
gives the proto manifest, resources.pb and proto res/ XML that an AAB module holds; the rest is laid out the way
bundletool / AGP do (base/manifest, base/dex, base/lib, base/assets, base/root, BundleConfig.pb).

    python tests/aab_check/make.py <aapt2> <in.apk> <out.aab>
    tests/build/Release/apkspy_platform_test.exe --aab-check <in.apk> <out.aab>
"""
import os
import subprocess
import sys
import tempfile
import zipfile

aapt2, src, dst = sys.argv[1:4]


def varint(v):
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        out.append(b | (0x80 if v else 0))
        if not v:
            return bytes(out)


def field(n, payload):
    return varint((n << 3) | 2) + varint(len(payload)) + payload


with tempfile.TemporaryDirectory() as work:
    proto = os.path.join(work, "proto.apk")
    subprocess.run([aapt2, "convert", "--output-format", "proto", "-o", proto, src], check=True)
    with zipfile.ZipFile(proto) as zin, zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as zout:
        # BundleConfig { bundletool { version: "1.15.6" } }
        zout.writestr("BundleConfig.pb", field(1, field(2, b"1.15.6")))
        counts = {}
        for info in zin.infolist():
            name = info.filename
            if name.endswith("/"):
                continue
            data = zin.read(name)
            if name == "AndroidManifest.xml":
                target = "base/manifest/AndroidManifest.xml"
            elif name == "resources.pb":
                target = "base/resources.pb"
            elif name.startswith("classes") and name.endswith(".dex") and "/" not in name:
                target = "base/dex/" + name
            elif name.startswith(("res/", "lib/", "assets/")):
                target = "base/" + name
            elif name.startswith("META-INF/"):
                continue  # signatures are not part of a bundle module
            else:
                target = "base/root/" + name
            kind = target.split("/")[1]
            counts[kind] = counts.get(kind, 0) + 1
            zout.writestr(target, data)
print("wrote", dst, counts)
