// Client-side probe: collect browser-layer claims, POST them, render the verdict.
// Every collector is fail-safe (returns null) and the whole probe is capped at 2 s.

const PROBE_TIMEOUT_MS = 2000;

// ---- minimal local WebGPU typings (avoid a @webgpu/types dependency) ----
interface GpuAdapterInfoLike {
  vendor?: string;
  architecture?: string;
  device?: string;
  description?: string;
}
interface GpuAdapterLike {
  info?: GpuAdapterInfoLike;
  requestAdapterInfo?: () => Promise<GpuAdapterInfoLike>;
}
interface GpuLike {
  requestAdapter(): Promise<GpuAdapterLike | null>;
}
interface UaDataLike {
  platform?: string;
  mobile?: boolean;
  brands?: { brand: string; version: string }[];
}
type Nav = Navigator & { gpu?: GpuLike; userAgentData?: UaDataLike };

// ---- report shape (mirrors BrowserReport in src/types.rs) ----
interface WebGlInfo {
  vendor: string | null;
  renderer: string | null;
  unmaskedVendor: string | null;
  unmaskedRenderer: string | null;
}
interface WebGpuInfo {
  vendor: string | null;
  architecture: string | null;
  device: string | null;
  description: string | null;
}
interface BrowserReport {
  userAgent: string | null;
  platform: string | null;
  uaData: { platform: string | null; mobile: boolean | null; brands: string[] } | null;
  timezone: string | null;
  tzOffsetMin: number | null;
  languages: string[];
  screen: { w: number; h: number; dpr: number } | null;
  hardwareConcurrency: number | null;
  maxTouchPoints: number | null;
  webdriver: boolean | null;
  webgl: WebGlInfo | null;
  webgpu: WebGpuInfo | null;
  probeMs: number | null;
}

type Status = "pass" | "contradiction" | "inconclusive";
interface Check {
  id: string;
  name: string;
  status: Status;
  wireValue: string;
  browserValue: string;
  detail: string;
}
interface VerifyResponse {
  sessionId: string;
  verdict: "PASS" | "CONTRADICTION" | "INCONCLUSIVE";
  wireNote?: string;
  wire: Record<string, unknown> | null;
  browser: BrowserReport;
  http: { userAgentHeader: string | null; acceptLanguage: string | null };
  checks: Check[];
}

// ---- collectors ----
function safe<T>(f: () => T): T | null {
  try {
    const v = f();
    return v === undefined ? null : v;
  } catch {
    return null;
  }
}

async function safeAsync<T>(f: () => Promise<T>): Promise<T | null> {
  try {
    const v = await f();
    return v === undefined ? null : v;
  } catch {
    return null;
  }
}

function withTimeout<T>(p: Promise<T | null>, ms: number): Promise<T | null> {
  return Promise.race([p, new Promise<null>((r) => setTimeout(() => r(null), ms))]);
}

const str = (v: unknown): string | null => (typeof v === "string" && v.length > 0 ? v : null);

function collectWebGl(): WebGlInfo | null {
  const canvas = document.createElement("canvas");
  const gl = (canvas.getContext("webgl") ||
    canvas.getContext("experimental-webgl")) as WebGLRenderingContext | null;
  if (!gl) return null;
  const info: WebGlInfo = {
    vendor: str(gl.getParameter(gl.VENDOR)),
    renderer: str(gl.getParameter(gl.RENDERER)),
    unmaskedVendor: null,
    unmaskedRenderer: null,
  };
  const ext = gl.getExtension("WEBGL_debug_renderer_info");
  if (ext) {
    info.unmaskedVendor = str(gl.getParameter(ext.UNMASKED_VENDOR_WEBGL));
    info.unmaskedRenderer = str(gl.getParameter(ext.UNMASKED_RENDERER_WEBGL));
  }
  return info;
}

async function collectWebGpu(): Promise<WebGpuInfo | null> {
  const gpu = (navigator as Nav).gpu;
  if (!gpu) return null;
  const adapter = await gpu.requestAdapter();
  if (!adapter) return null;
  let i: GpuAdapterInfoLike | undefined = adapter.info;
  if (!i && adapter.requestAdapterInfo) i = await adapter.requestAdapterInfo();
  if (!i) return null;
  return {
    vendor: str(i.vendor),
    architecture: str(i.architecture),
    device: str(i.device),
    description: str(i.description),
  };
}

async function collect(): Promise<BrowserReport> {
  const t0 = performance.now();
  const nav = navigator as Nav;
  // Kick off the async collector first so it overlaps with the sync ones.
  const gpuP = withTimeout(safeAsync(collectWebGpu), PROBE_TIMEOUT_MS - 100);
  const report: BrowserReport = {
    userAgent: safe(() => nav.userAgent),
    platform: safe(() => nav.platform),
    uaData: safe(() => {
      const u = nav.userAgentData;
      if (!u) return null;
      return {
        platform: str(u.platform),
        mobile: typeof u.mobile === "boolean" ? u.mobile : null,
        brands: (u.brands || []).map((b) => `${b.brand} ${b.version}`),
      };
    }),
    timezone: safe(() => Intl.DateTimeFormat().resolvedOptions().timeZone),
    tzOffsetMin: safe(() => new Date().getTimezoneOffset()),
    languages: safe(() => Array.from(nav.languages || [])) || [],
    screen: safe(() => ({ w: screen.width, h: screen.height, dpr: window.devicePixelRatio })),
    hardwareConcurrency: safe(() => nav.hardwareConcurrency),
    maxTouchPoints: safe(() => nav.maxTouchPoints),
    webdriver: safe(() => (typeof nav.webdriver === "boolean" ? nav.webdriver : null)),
    webgl: safe(collectWebGl),
    webgpu: await gpuP,
    probeMs: null,
  };
  report.probeMs = Math.round((performance.now() - t0) * 10) / 10;
  return report;
}

// ---- rendering (textContent only: every value here is attacker-controlled) ----
function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  text?: string | null,
  cls?: string,
): HTMLElementTagNameMap[K] {
  const e = document.createElement(tag);
  if (text != null) e.textContent = text;
  if (cls) e.className = cls;
  return e;
}

const $ = (id: string): HTMLElement => {
  const e = document.getElementById(id);
  if (!e) throw new Error(`missing #${id}`);
  return e;
};

const fmt = (v: unknown): string => {
  if (v === null || v === undefined || v === "") return "—";
  if (Array.isArray(v)) return v.length ? v.join(", ") : "—";
  if (typeof v === "object") return JSON.stringify(v);
  return String(v);
};

function kv(target: HTMLElement, rows: [string, unknown][]): void {
  const dl = el("dl");
  for (const [k, v] of rows) {
    dl.append(el("dt", k), el("dd", fmt(v)));
  }
  target.replaceChildren(dl);
}

function render(r: VerifyResponse): void {
  const banner = $("verdict");
  banner.textContent = r.verdict;
  banner.className = `verdict ${r.verdict.toLowerCase()}`;
  const bad = r.checks.filter((c) => c.status === "contradiction");
  $("summary").textContent = bad.length
    ? bad.map((c) => c.detail).join("  ·  ")
    : r.wireNote || "Wire and browser layers agree.";

  const w = r.wire;
  if (w) {
    kv($("wire"), [
      ["src", `${w.src}:${w.srcPort}`],
      ["dst port", w.dstPort],
      ["ttl", w.ttl],
      ["initial ttl", w.inferredInitialTtl],
      ["hops", w.hops],
      ["window", w.window],
      ["mss", w.mss],
      ["wscale", w.wscale],
      ["sack", w.sackPerm],
      ["timestamps", w.timestamps],
      ["options", w.optionsOrder],
      ["df", w.df],
      ["ip id", w.ipId],
    ]);
  } else {
    $("wire").replaceChildren(el("p", r.wireNote || "No SYN captured.", "note"));
  }

  const b = r.browser;
  kv($("browser"), [
    ["userAgent", b.userAgent],
    ["platform", b.platform],
    ["uaData", b.uaData ? `${fmt(b.uaData.platform)} mobile=${fmt(b.uaData.mobile)}` : null],
    ["brands", b.uaData?.brands],
    ["timezone", `${fmt(b.timezone)} (${fmt(b.tzOffsetMin)} min)`],
    ["languages", b.languages],
    ["screen", b.screen ? `${b.screen.w}×${b.screen.h} @${b.screen.dpr}x` : null],
    ["cores", b.hardwareConcurrency],
    ["touch points", b.maxTouchPoints],
    ["webdriver", b.webdriver],
    ["webgl", b.webgl ? b.webgl.unmaskedRenderer || b.webgl.renderer : null],
    ["webgpu", b.webgpu ? [b.webgpu.vendor, b.webgpu.architecture, b.webgpu.description].filter(Boolean).join(" / ") : null],
    ["probe ms", b.probeMs],
  ]);

  kv($("http"), [
    ["User-Agent", r.http.userAgentHeader],
    ["Accept-Language", r.http.acceptLanguage],
    ["session", r.sessionId],
  ]);

  const tbody = $("checks");
  tbody.replaceChildren(
    ...r.checks.map((c) => {
      const tr = el("tr", null, c.status);
      tr.append(
        el("td", c.name),
        el("td", c.wireValue),
        el("td", c.browserValue),
        el("td", c.status.toUpperCase(), "st"),
        el("td", c.detail),
      );
      return tr;
    }),
  );

  $("raw").textContent = JSON.stringify(r, null, 2);
}

function showError(msg: string): void {
  const banner = $("verdict");
  banner.textContent = "ERROR";
  banner.className = "verdict inconclusive";
  $("summary").textContent = msg;
}

async function run(): Promise<void> {
  const btn = $("rerun") as HTMLButtonElement;
  btn.disabled = true;
  $("verdict").textContent = "PROBING…";
  $("verdict").className = "verdict inconclusive";
  try {
    const report = await withTimeout(safeAsync(collect), PROBE_TIMEOUT_MS);
    const body = JSON.stringify(report ?? {});
    const res = await fetch("/api/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body,
      cache: "no-store",
    });
    if (!res.ok) throw new Error(`/api/verify → HTTP ${res.status}`);
    render((await res.json()) as VerifyResponse);
  } catch (e) {
    showError(e instanceof Error ? e.message : String(e));
  } finally {
    btn.disabled = false;
  }
}

document.addEventListener("DOMContentLoaded", () => {
  $("rerun").addEventListener("click", () => void run());
  void run();
});
