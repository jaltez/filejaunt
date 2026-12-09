// Receiver-side storage. Preferred: a picked File System Access directory;
// else OPFS (origin-private, survives reloads — required for resume); else an
// in-memory map finalized through an <a download> blob URL.

// Bytes backed by a plain ArrayBuffer (DOM BufferSource-compatible).
export type Bytes = Uint8Array<ArrayBuffer>;

export interface Sink {
  writeChunk(index: number, chunkSize: number, data: Bytes): Promise<void>;
  /** Commit everything written so far; the sink stays writable. Must be
   *  awaited before any snapshot claiming these chunks exists on disk. */
  flush(): Promise<void>;
  close(): Promise<void>;
  /** Read a bounded range (streaming verification; never load whole files). */
  readSlice(offset: number, length: number): Promise<Bytes>;
  /** Disk-backed file/blob for the download link (no full read into RAM). */
  downloadBlob(): Promise<Blob>;
  describe(): string;
}

export interface StoredFile {
  id: number;
  name: string;
  path: string;
  size: number;
  /** Negotiated chunk size; memory-mode verification reads by it. */
  chunkSize: number;
}

// Minimal structural types for OPFS/FSA handles (lib.dom coverage varies).
export interface FjDirHandle {
  kind: 'directory';
  name: string;
  getDirectoryHandle(name: string, opts?: { create?: boolean }): Promise<FjDirHandle>;
  getFileHandle(name: string, opts?: { create?: boolean }): Promise<FjFileHandle>;
}
export interface FjFileHandle {
  kind: 'file';
  name: string;
  createWritable(opts?: { keepExistingData?: boolean }): Promise<FjWritable>;
  getFile(): Promise<File>;
}
export interface FjWritable {
  write(
    opts:
      | { type: 'write'; position: number; data: BufferSource }
      | { type: 'truncate'; size: number },
  ): Promise<void>;
  close(): Promise<void>;
  abort?(): Promise<void>;
}

/** Folder mode pre-write report: entries that would replace a file already
 *  in the picked directory, and entries whose name or folder path is
 *  dot-prefixed (hidden in most file managers). */
export interface ReceiveCheck {
  collisions: string[];
  hidden: string[];
}

const FLUSH_CHUNKS = 128;

/** Manifest-style entry to its path relative to the picked directory. */
function target(e: { name: string; path: string }): string {
  return e.path ? `${e.path}/${e.name}` : e.name;
}

function newBytes(n: number): Bytes {
  return new Uint8Array(new ArrayBuffer(n));
}

class DirSink implements Sink {
  private writable: FjWritable | null = null;
  private sinceFlush = 0;
  private initialized = false;
  constructor(
    private readonly file: FjFileHandle,
    private readonly label: string,
    private readonly size: number,
  ) {}

  private async w(): Promise<FjWritable> {
    if (!this.writable) {
      // keepExistingData preserves chunks already on disk (resume); the
      // one-shot truncate fixes a stale larger file's tail immediately.
      const w = await this.file.createWritable({ keepExistingData: true });
      if (!this.initialized) {
        try {
          await w.write({ type: 'truncate', size: this.size });
        } catch (err) {
          await w.abort?.().catch(() => {});
          throw err;
        }
        this.initialized = true;
      }
      this.writable = w;
    }
    return this.writable;
  }

  async writeChunk(index: number, chunkSize: number, data: Bytes): Promise<void> {
    const w = await this.w();
    await w.write({ type: 'write', position: index * chunkSize, data });
    // OPFS writables are transactional: an abrupt page death discards
    // everything since the last close(). Commit every 128 chunks (2 MiB) so
    // a crash loses little; the engine flushes before every snapshot.
    if (++this.sinceFlush >= FLUSH_CHUNKS) await this.flush();
  }

  /** close() on the stream is the commit: it swaps the pending data into
   *  place. The next write reopens over the committed bytes. */
  async flush(): Promise<void> {
    const w = this.writable;
    if (!w) return;
    this.writable = null;
    this.sinceFlush = 0;
    await w.close();
  }

  async close(): Promise<void> {
    await this.flush();
  }

  async readSlice(offset: number, length: number): Promise<Bytes> {
    const f = await this.file.getFile();
    const end = Math.min(offset + length, f.size);
    if (offset >= end) return newBytes(0);
    return new Uint8Array(await f.slice(offset, end).arrayBuffer()) as Bytes;
  }

  async downloadBlob(): Promise<Blob> {
    // File is disk-backed: the object URL streams, no RAM copy.
    return this.file.getFile();
  }

  describe(): string {
    return this.label;
  }
}

class MemorySink implements Sink {
  private parts: (Bytes | undefined)[] = [];
  constructor(private readonly stored: StoredFile) {}

  async writeChunk(index: number, _chunkSize: number, data: Bytes): Promise<void> {
    this.parts[index] = data;
  }

  async flush(): Promise<void> {
    /* nothing to commit */
  }

  async close(): Promise<void> {
    /* nothing to flush */
  }

  async readSlice(offset: number, length: number): Promise<Bytes> {
    const chunkSize = this.stored.chunkSize || 16384;
    const slices: Bytes[] = [];
    let total = 0;
    for (let i = Math.floor(offset / chunkSize); i * chunkSize < offset + length; i++) {
      const p = this.parts[i];
      if (!p) continue;
      const start = Math.max(0, offset - i * chunkSize);
      const end = Math.min(p.length, offset + length - i * chunkSize);
      if (end <= start) continue;
      const part = p.subarray(start, end) as Bytes;
      slices.push(part);
      total += part.length;
    }
    const out = newBytes(total);
    let o = 0;
    for (const part of slices) {
      out.set(part, o);
      o += part.length;
    }
    return out;
  }

  async downloadBlob(): Promise<Blob> {
    return new Blob(this.parts.filter((p): p is Bytes => !!p));
  }

  describe(): string {
    return 'memory';
  }
}

export class ReceiverStore {
  private readonly written = new Set<string>();

  private constructor(
    readonly sid: string,
    private readonly dir: FjDirHandle | null,
    readonly mode: 'fsa' | 'opfs' | 'memory',
  ) {}

  static async create(sid: string, pickedDir: FjDirHandle | null): Promise<ReceiverStore> {
    let dir = pickedDir;
    let mode: 'fsa' | 'opfs' | 'memory' = 'fsa';
    if (!dir) {
      try {
        const storage = navigator.storage as unknown as { getDirectory(): Promise<FjDirHandle> };
        const root = await storage.getDirectory();
        dir = await root.getDirectoryHandle(`filejaunt-${sid}`, { create: true });
        mode = 'opfs';
      } catch {
        dir = null;
        mode = 'memory';
      }
    }
    return new ReceiverStore(sid, dir, mode);
  }

  async sink(entry: StoredFile): Promise<Sink> {
    if (!this.dir) return new MemorySink(entry);
    let d = this.dir;
    if (entry.path) {
      for (const part of entry.path.split('/').filter(Boolean)) {
        d = await d.getDirectoryHandle(part, { create: true });
      }
    }
    const fh = await d.getFileHandle(entry.name, { create: true });
    const where = this.mode === 'opfs' ? `private storage: filejaunt-${this.sid}/` : '';
    this.written.add(target(entry));
    return new DirSink(fh, `${where}${target(entry)}`, entry.size);
  }

  /** True once this session wrote the target, or the host consented to it. */
  isWritten(entry: { name: string; path: string }): boolean {
    return this.written.has(target(entry));
  }

  /** Record the host's consent for every entry. */
  markWritten(entries: { name: string; path: string }[]): void {
    for (const e of entries) this.written.add(target(e));
  }

  /** Folder mode only: which of `entries` would overwrite what is already
   *  there, and which are hidden. Private storage (OPFS/memory) is this
   *  origin's own: it never prompts, so there is nothing to inspect. */
  async inspect(entries: { name: string; path: string }[]): Promise<ReceiveCheck> {
    const collisions: string[] = [];
    const hidden: string[] = [];
    if (!this.dir || this.mode !== 'fsa') return { collisions, hidden };
    for (const e of entries) {
      const rel = target(e);
      if (e.name.startsWith('.') || e.path.split('/').some((p) => p.startsWith('.'))) hidden.push(rel);
      let d = this.dir;
      try {
        // no create: a missing folder or file throws NotFoundError — the
        // target is free
        for (const part of e.path.split('/').filter(Boolean)) d = await d.getDirectoryHandle(part);
        await d.getFileHandle(e.name);
      } catch (err) {
        const name = (err as DOMException)?.name;
        if (name === 'NotFoundError') continue;
        // a folder squatting on the file's name (TypeMismatchError) makes
        // the write fail: count it; a lost permission or anything else
        // cannot be judged here, so the check refuses to vouch for it
        if (name !== 'TypeMismatchError') throw err;
      }
      collisions.push(rel);
    }
    return { collisions, hidden };
  }

  /** Ephemeral by construction: drop this session's private directory. A
   *  picked folder is the user's — never touched. */
  async remove(): Promise<void> {
    if (this.mode !== 'opfs' || !this.dir) return;
    try {
      const storage = navigator.storage as unknown as {
        getDirectory(): Promise<FileSystemDirectoryHandle>;
      };
      const root = await storage.getDirectory();
      await root.removeEntry(`filejaunt-${this.sid}`, { recursive: true });
    } catch {
      /* already gone, or storage unavailable */
    }
  }
}
