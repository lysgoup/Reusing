#!/usr/bin/env python3
"""Download a public OSS-Fuzz corpus (Python 3.9+, standard library only).

Example:
  python3 download_oss_fuzz_corpus.py /data/libpng libpng libpng_read_fuzzer

The destination is created if needed and must be empty. It will contain
corpus/ (extracted inputs), public.zip, and metadata.json. No target-name
prefix is added automatically: use the exact OSS-Fuzz harness name.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import sys
import tempfile
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
import zipfile


def extract_corpus(archive, destination):
    """Validate paths before extracting; reject traversal and symlinks."""
    with zipfile.ZipFile(archive) as zf:
        entries = zf.infolist()
        for item in entries:
            path = PurePosixPath(item.filename)
            if (path.is_absolute() or '..' in path.parts
                    or '\\' in item.filename or ':' in item.filename
                    or stat.S_ISLNK(item.external_attr >> 16)):
                raise ValueError(f'Unsafe ZIP entry: {item.filename!r}')
        destination.mkdir()
        count = 0
        for item in entries:
            path = destination.joinpath(*PurePosixPath(item.filename).parts)
            if item.is_dir():
                path.mkdir(parents=True, exist_ok=True)
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(item) as source, path.open('xb') as output:
                    shutil.copyfileobj(source, output)
                count += 1
        if not count:
            raise ValueError('Downloaded ZIP contains no corpus inputs.')
        return count


def download(output, project, target, timeout):
    output = output.expanduser().absolute()
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise ValueError(f'Destination must be an empty directory: {output}')
    output.parent.mkdir(parents=True, exist_ok=True)
    url = (f'https://storage.googleapis.com/{project}-backup.'
           f'clusterfuzz-external.appspot.com/corpus/libFuzzer/{target}/public.zip')
    print(f'Downloading: {url}', flush=True)
    # Stage the complete download and extraction before publishing results.
    with tempfile.TemporaryDirectory(prefix='.oss-fuzz-', dir=output.parent) as work:
        work = Path(work)
        archive = work / 'public.zip'
        digest = hashlib.sha256()
        size = 0
        request = Request(url, headers={'User-Agent': 'oss-fuzz-corpus-downloader/1.0'})
        with urlopen(request, timeout=timeout) as response, archive.open('wb') as stream:
            headers = {name: response.headers.get(name) for name in
                       ('Last-Modified', 'ETag', 'x-goog-generation')}
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                stream.write(chunk)
                digest.update(chunk)
                size += len(chunk)
        count = extract_corpus(archive, work / 'corpus')
        metadata = {
            'project': project, 'fuzz_target': target, 'url': url,
            'downloaded_at_utc': datetime.now(timezone.utc).isoformat(),
            'sha256': digest.hexdigest(), 'archive_size_bytes': size,
            'input_count': count, 'http_headers': headers,
            'note': 'Public backup; download time is not the corpus generation time.',
        }
        (work / 'metadata.json').write_text(
            json.dumps(metadata, indent=2) + '\n', encoding='utf-8')
        output.mkdir(exist_ok=True)
        if any(output.iterdir()):
            raise ValueError('Destination changed during download; refusing to overwrite.')
        for name in ('public.zip', 'corpus', 'metadata.json'):
            shutil.move(str(work / name), str(output / name))
    print(f'Saved {count} inputs to {output / "corpus"}')
    print(f'SHA-256: {digest.hexdigest()}')


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('output', type=Path, help='Empty destination directory')
    parser.add_argument('project', help='OSS-Fuzz project, e.g. libpng')
    parser.add_argument('target', help='Exact harness name, e.g. libpng_read_fuzzer')
    parser.add_argument('--timeout', type=float, default=120,
                        help='Network socket timeout in seconds (default: 120)')
    args = parser.parse_args()
    for name in ('project', 'target'):
        if not re.fullmatch(r'[A-Za-z0-9_.-]+', getattr(args, name)):
            parser.error(f'{name} must contain only letters, digits, _, . or -')
    if args.timeout <= 0:
        parser.error('--timeout must be positive')
    try:
        download(args.output, args.project, args.target, args.timeout)
    except HTTPError as exc:
        print(f'Error: HTTP {exc.code}. Check the project and exact harness name; '
              'a public corpus may be unavailable for this target.', file=sys.stderr)
        return 1
    except (OSError, URLError, ValueError, zipfile.BadZipFile, RuntimeError) as exc:
        print(f'Error: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
