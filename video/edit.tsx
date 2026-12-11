// harness-audit promo: 3 scenes, 24 s, 1280x720 at 24 fps. Render: raea render edit.tsx -o out/harness-audit.mp4
import { AbsoluteFill, Composition, Sequence, interpolate, registerRoot, useCurrentFrame } from "raea";

const W = 1280;
const H = 720;
const FPS = 24;
const SCENE = FPS * 8;
const mono = "Menlo, Consolas, monospace";
const sans = "Helvetica, Arial, sans-serif";

function typed(text: string, frame: number, start: number, perFrame = 1.2) {
  const n = Math.max(0, Math.floor((frame - start) * perFrame));
  return text.slice(0, n);
}

function show(frame: number, at: number) {
  return interpolate(frame, [at, at + 6], [0, 1], { extrapolateLeft: "clamp", extrapolateRight: "clamp" });
}

function Term({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <AbsoluteFill style={{ background: "#0b0f14", justifyContent: "center", alignItems: "center" }}>
      <div style={{ width: 1040, background: "#121821", border: "1px solid #223244", borderRadius: 14, padding: 36, fontFamily: mono, fontSize: 30, lineHeight: 1.6, color: "#e6edf3" }}>
        <div style={{ fontFamily: sans, fontSize: 22, color: "#8b98a5", marginBottom: 18 }}>{title}</div>
        {children}
      </div>
    </AbsoluteFill>
  );
}

function Block() {
  const f = useCurrentFrame();
  return (
    <Term title="An agent runs a command">
      <div>
        <span style={{ color: "#4ade80" }}>agent $ </span>
        {typed("rm -rf ~", f, 10)}
      </div>
      <div style={{ opacity: show(f, 70), color: "#f87171", marginTop: 24, fontWeight: 700 }}>BLOCKED</div>
      <div style={{ opacity: show(f, 80), color: "#f87171" }}>harness-audit guard: dangerous command:</div>
      <div style={{ opacity: show(f, 88), color: "#f87171" }}>recursive delete of / or home. Ask the user.</div>
      <div style={{ opacity: show(f, 130), color: "#8b98a5", marginTop: 24, fontFamily: sans, fontSize: 26 }}>Exit 2. The call never ran.</div>
    </Term>
  );
}

function Audit() {
  const f = useCurrentFrame();
  return (
    <Term title="Is anything really enforcing the rules?">
      <div>
        <span style={{ color: "#4ade80" }}>$ </span>
        {typed("python3 -m harness_audit audit", f, 6)}
      </div>
      <div style={{ opacity: show(f, 60), color: "#f87171", marginTop: 20 }}>[HIGH] PreToolUse hook fails open</div>
      <div style={{ opacity: show(f, 80), color: "#f87171" }}>[HIGH] hook points at a missing file</div>
      <div style={{ opacity: show(f, 100), color: "#f87171" }}>[HIGH] agent has no PreToolUse hook</div>
      <div style={{ opacity: show(f, 125), color: "#facc15" }}>[WARN] rules file is writable by the agent</div>
      <div style={{ opacity: show(f, 150), color: "#8b98a5", marginTop: 18, fontFamily: sans, fontSize: 26 }}>Rules are a request. Hooks are enforcement.</div>
    </Term>
  );
}

function Outro() {
  const f = useCurrentFrame();
  return (
    <AbsoluteFill style={{ background: "#0b0f14", color: "#e6edf3", justifyContent: "center", padding: "0 90px", fontFamily: sans }}>
      <div style={{ opacity: show(f, 4), fontSize: 54, fontWeight: 700, letterSpacing: "-0.02em" }}>harness-audit</div>
      <div style={{ opacity: show(f, 30), fontSize: 30, lineHeight: 1.5, marginTop: 26, color: "#c9d4df", maxWidth: 1000 }}>
        Never edit your own rules, hooks or allowlists; ask before any new domain, installer, delete or push; never print secrets. A hook enforces this.
      </div>
      <div style={{ opacity: show(f, 90), fontSize: 34, marginTop: 40, color: "#4ade80", fontFamily: mono }}>harness-audit.du1.uk</div>
      <div style={{ opacity: show(f, 100), fontSize: 26, marginTop: 8, color: "#8b98a5", fontFamily: mono }}>github.com/jovylle/harness-audit</div>
    </AbsoluteFill>
  );
}

function Edit() {
  return (
    <AbsoluteFill style={{ background: "#0b0f14" }}>
      <Sequence from={0} durationInFrames={SCENE}><Block /></Sequence>
      <Sequence from={SCENE} durationInFrames={SCENE}><Audit /></Sequence>
      <Sequence from={SCENE * 2} durationInFrames={SCENE}><Outro /></Sequence>
    </AbsoluteFill>
  );
}

registerRoot(() => <Composition id="edit" component={Edit} width={W} height={H} fps={FPS} durationInFrames={SCENE * 3} />);
