// Receiver-side storage. Preferred: a picked File System Access directory;
// else OPFS (origin-private, survives reloads — required for resume); else an
// in-memory map finalized through an <a download> blob URL. Unverified bytes
// always land in `<name>.fjpart`; the final name is taken only once the
// whole-file hash verified.

// Bytes backed by a plain ArrayBuffer (DOM BufferSource-compatible).
export type Bytes = Uint8Array<ArrayBuffer>;

export interface Sink {
  writeChunk(index: number, chunkSize: number, data: Bytes): Promise<void>;
  /** Commit everything written so far; the sink stays writable. Must be
   *  awaited before any snapshot claiming these chunks exists on disk. */
  flush(): Promise<void>;
  close(): Promise<void>;
  /** The final hash verified: the file takes its final name. Call after
   *  close(); a no-op for a sink that was never staged. */
  commit(): Promise<void>;
  /** Unverified bytes must not outlive the session (abort): drop whatever
   *  this sink staged. A verified file is never touched. */
  discard(): Promise<void>;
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
  /** The core already verified this file (a resume): open it under its
   *  final name instead of staging a new `.fjpart`. */
  verified?: boolean;
}

// Minimal structural types for OPFS/FSA handles (lib.dom coverage varies).
export interface FjDirHandle {
  kind: 'directory';
  name: string;
  getDirectoryHandle(name: string, opts?: { create?: boolean }): Promise<FjDirHandle>;
  getFileHandle(name: string, opts?: { create?: boolean }): Promise<FjFileHandle>;
  removeEntry(name: string, opts?: { recursive?: boolean }): Promise<void>;
}
export interface FjFileHandle {
  kind: 'file';
  name: string;
  createWritable(opts?: { keepExistingData?: boolean }): Promise<FjWritable>;
  getFile(): Promise<File>;
  /** Rename inside the parent directory (Chromium >= 129); absent where
   *  the final name must be written from the staged bytes instead. */
  move?(newName: string): Promise<void>;
}
export interface FjWritable {
  write(
    opts:
      | { type: 'write'; position: number; data: BufferSource }
      | { type: 'truncate'; size: number }
      | Blob,
  ): Promise<void>;
  close(): Promise<void>;
}

/** Folder mode pre-write report: entries that would replace a file already
 *  in the picked directory, and entries whose name or folder path is
 *  dot-prefixed (hidden in most file managers). */
export interface ReceiveCheck {
  collisions: string[];
  hidden: string[];
}

const FLUSH_CHUNKS = 128;
/** Staging suffix of a file whose hash has not verified yet. Reserved by
 *  fj-protocol: no manifest may carry a name ending in it. */
export const PART_SUFFIX = '.fjpart';

/** Manifest-style entry to its path relative to the picked directory. */
function target(e: { name: string; path: string }): string {
  return e.path ? `${e.path}/${e.name}` : e.name;
}

function newBytes(n: number): Bytes {
  return new Uint8Array(new ArrayBuffer(n));
}

/**
 * File System Access / OPFS sink. Unverified bytes go to `<name>.fjpart`
 * and the final name is taken only in commit() — a rename where the browser
 * supports it, else a copy of the staged bytes — so an interrupted, failed
 * or refused session never leaves a partial or wrong file under the name
 * the user expects. A resumed file reopens its `.fjpart` in place;
 * `staged` false is a sink over an already-verified file (resume: its
 * download link), which commit/discard never touch.
 */
class DirSink implements Sink {
  private writable: FjWritable | null = null;
  private sinceFlush = 0;
  private initialized = false;
  /** The file backing the sink right now: the `.fjpart` while staged. */
  private file: FjFileHandle;

  constructor(
    private readonly dir: FjDirHandle,
    file: FjFileHandle,
    private readonly name: string,
    private readonly label: string,
    private readonly size: number,
    private staged: boolean,
  ) {
    this.file = file;
  }

  private async w(): Promise<FjWritable> {
    if (!this.writable) {
      // keepExistingData preserves chunks already on disk (resume); the
      // one-shot truncate fixes a stale larger file's tail immediately.
      this.writable = await this.file.createWritable({ keepExistingData: true });
      if (!this.initialized) {
        this.initialized = true;
        await this.writable.write({ type: 'truncate', size: this.size });
      }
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

  async commit(): Promise<void> {
    if (!this.staged) return;
    await this.flush();
    const part = this.file;
    if (part.move) {
      // one rename: the final name never holds a partial byte
      await part.move(this.name);
    } else {
      // no rename here: the staged bytes are copied over the final name
      // (streamed, never in RAM as a whole), then the staging file goes
      const out = await this.dir.getFileHandle(this.name, { create: true });
      const w = await out.createWritable();
      await w.write(await part.getFile());
      await w.close();
      await this.dir.removeEntry(part.name).catch(() => {});
    }
    this.file = await this.dir.getFileHandle(this.name);
    this.staged = false;
  }

  async discard(): Promise<void> {
    if (!this.staged) return;
    this.staged = false;
    this.writable = null;
    await this.dir.removeEntry(this.file.name).catch((e) => {
      if ((e as DOMException)?.name !== 'NotFoundError') throw e;
    });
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

  async commit(): Promise<void> {
    /* the parts are the file */
  }

  async discard(): Promise<void> {
    this.parts = [];
  }

  async readSlice(offset: number, length: number): Promise<Bytes> {
    const chunkSize = this.stored.chunkSize || 16384;
    let out = newBytes(0);
    let o = 0;
    for (let i = Math.floor(offset / chunkSize); i * chunkSize < offset + length; i++) {
      const p = this.parts[i];
      if (!p) continue;
      const start = Math.max(0, offset - i * chunkSize);
      const end = Math.min(p.length, offset + length - i * chunkSize);
      if (end <= start) continue;
      const part = p.subarray(start, end) as Bytes;
      const merged = newBytes(out.length + part.length);
      merged.set(out, 0);
      merged.set(part, out.length);
      out = merged;
      o += part.length;
    }
    void o;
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
    const where = this.mode === 'opfs' ? `private storage: filejaunt-${this.sid}/` : '';
    const label = `${where}${target(entry)}`;
    this.written.add(target(entry));
    if (entry.verified) {
      return new DirSink(d, await d.getFileHandle(entry.name, { create: true }), entry.name, label, entry.size, false);
    }
    return new DirSink(d, await d.getFileHandle(entry.name + PART_SUFFIX, { create: true }), entry.name, label, entry.size, true);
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
   *  there, and which are hidden. A leftover `<name>.fjpart` of an earlier,
   *  interrupted attempt counts as a collision too: it is about to be
   *  replaced. Private storage (OPFS/memory) is this origin's own: it never
   *  prompts, so there is nothing to inspect. */
  async inspect(entries: { name: string; path: string }[]): Promise<ReceiveCheck> {
    const collisions: string[] = [];
    const hidden: string[] = [];
    if (!this.dir || this.mode !== 'fsa') return { collisions, hidden };
    for (const e of entries) {
      const rel = target(e);
      if (e.name.startsWith('.') || e.path.split('/').some((p) => p.startsWith('.'))) hidden.push(rel);
      let d = this.dir;
      try {
        // no create: a missing folder throws NotFoundError — nothing of
        // this entry can be there
        for (const part of e.path.split('/').filter(Boolean)) d = await d.getDirectoryHandle(part);
      } catch (err) {
        const name = (err as DOMException)?.name;
        if (name === 'NotFoundError') continue;
        // a file squatting on a folder's name (TypeMismatchError) makes the
        // write fail: count it; a lost permission or anything else cannot be
        // judged here, so the check refuses to vouch for it
        if (name !== 'TypeMismatchError') throw err;
        collisions.push(rel);
        continue;
      }
      // what is there gets replaced: the final name, or only the staging
      // file an interrupted attempt left behind (reported by its own name)
      const occupied: string[] = [];
      for (const candidate of [e.name, e.name + PART_SUFFIX]) {
        try {
          await d.getFileHandle(candidate);
          occupied.push(candidate);
        } catch (err) {
          const name = (err as DOMException)?.name;
          if (name === 'NotFoundError') continue;
          // a folder squatting on the file's name makes the write fail: it
          // counts as a collision too
          if (name !== 'TypeMismatchError') throw err;
          occupied.push(candidate);
        }
      }
      if (occupied.length) collisions.push(e.path ? `${e.path}/${occupied[0]}` : occupied[0]);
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
