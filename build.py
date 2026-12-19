"""Makes dist/RateLimit-<version>.zip, with one folder in it, as Fyuhls wants."""
import json, pathlib, zipfile
root = pathlib.Path(__file__).parent
version = json.loads((root / 'RateLimit/plugin.json').read_text('utf8'))['version']
(root / 'dist').mkdir(exist_ok=True)
out = root / f'dist/RateLimit-{version}.zip'
with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as z:
    for f in sorted((root / 'RateLimit').iterdir()):
        z.write(f, f'RateLimit/{f.name}')
print(out)
