import { Check, Copy, Gauge, RefreshCw, Shield, Terminal } from 'lucide-react';
import { useState } from 'react';
import type { UsageTotals, WatchdogStatus } from '../types';
import { formatTimeAgo } from '../utils/format';

interface VpnRotationPanelProps {
    totals: UsageTotals;
    watchdog: WatchdogStatus | null;
    rotating: boolean;
    optimizing: boolean;
    onRotate: (reason?: string) => Promise<void>;
    onOptimize: () => Promise<void>;
}

const API_ROTATE_CMD = `# Public (no key required when public_no_auth = true; respects cooldown)
curl -X POST https://relay.asepharyana.my.id/api/rotate \\
  -H "Content-Type: application/json" \\
  -d '{"reason":"manual"}'

# Optional: with relay API key
# -H "Authorization: Bearer $RELAY_TOKEN"`;

export function VpnRotationPanel({
    totals,
    watchdog,
    rotating,
    optimizing,
    onRotate,
    onOptimize,
}: VpnRotationPanelProps) {
    const [reason, setReason] = useState('');
    const [copied, setCopied] = useState(false);

    const exitIp = watchdog?.exit_ip || watchdog?.ip || '—';
    const hostIp = watchdog?.host_ip || '—';
    const profile = watchdog?.profile || '—';
    const latencyMs = typeof watchdog?.latency_ms === 'number' ? watchdog.latency_ms : null;
    const regionLatencies = watchdog?.region_latencies ?? [];
    const healthy = watchdog?.healthy;
    const proxyFailures = watchdog?.proxy_failures ?? 0;
    const lastRotateIso =
        typeof watchdog?.last_rotate_at === 'number' ? new Date(watchdog.last_rotate_at * 1000).toISOString() : null;
    const rotations = [...(watchdog?.rotations ?? [])].reverse();

    const handleCopy = async () => {
        try {
            await navigator.clipboard.writeText(API_ROTATE_CMD);
            setCopied(true);
            setTimeout(() => setCopied(false), 1800);
        } catch {
            setCopied(false);
        }
    };

    return (
        <div className="flex min-w-0 flex-col gap-4">
            <div className="flex min-w-0 flex-col gap-4 rounded-[14px] border border-border-subtle bg-surface p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                        <Shield className="size-4 text-primary" />
                        <span className="text-xs font-semibold tracking-wider text-text-muted uppercase">
                            VPN Exit Status
                        </span>
                    </div>
                    <span
                        className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 font-mono text-[11px] font-medium ${
                            healthy === true
                                ? 'border-success/30 bg-success/10 text-success'
                                : healthy === false
                                  ? 'border-danger/30 bg-danger/10 text-danger'
                                  : 'border-border bg-surface-2 text-text-muted'
                        }`}
                    >
                        <span
                            className={`inline-block size-1.5 rounded-full ${
                                healthy === true ? 'bg-success' : healthy === false ? 'bg-danger' : 'bg-text-muted'
                            }`}
                        />
                        {healthy === true ? 'Healthy' : healthy === false ? 'Unhealthy' : 'Unknown'}
                    </span>
                </div>

                <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
                    <div className="rounded-lg border border-border-subtle bg-bg-alt p-3">
                        <p className="text-[10px] font-semibold tracking-wider text-text-muted uppercase">Exit IP</p>
                        <p className="mt-1 truncate font-mono text-sm font-bold text-success">{exitIp}</p>
                        <p className="mt-0.5 font-mono text-[10px] text-text-muted">Host: {hostIp}</p>
                    </div>
                    <div className="rounded-lg border border-border-subtle bg-bg-alt p-3">
                        <p className="text-[10px] font-semibold tracking-wider text-text-muted uppercase">
                            Active Profile
                        </p>
                        <p className="mt-1 truncate font-mono text-xs font-semibold text-text-main" title={profile}>
                            {profile}
                        </p>
                        <p className="mt-0.5 font-mono text-[10px] text-text-muted">
                            Ping: {latencyMs !== null ? `${latencyMs} ms` : '—'}
                        </p>
                    </div>
                    <div className="rounded-lg border border-border-subtle bg-bg-alt p-3">
                        <p className="text-[10px] font-semibold tracking-wider text-text-muted uppercase">
                            Last Rotated
                        </p>
                        <p className="mt-1 font-mono text-sm font-bold text-text-main">
                            {lastRotateIso ? formatTimeAgo(lastRotateIso) : '—'}
                        </p>
                        <p className="mt-0.5 font-mono text-[10px] text-text-muted">Failures: {proxyFailures}</p>
                    </div>
                    <div className="rounded-lg border border-border-subtle bg-bg-alt p-3">
                        <p className="text-[10px] font-semibold tracking-wider text-text-muted uppercase">Policy</p>
                        <p className="mt-1 font-mono text-sm font-bold text-text-main">
                            {totals.cooldownSecs ?? 20}s cooldown
                        </p>
                        <p className="mt-0.5 font-mono text-[10px] text-text-muted">
                            Auto-rotate: {totals.autoRotate ? 'ON' : 'OFF'}
                        </p>
                    </div>
                </div>

                <div className="flex flex-col gap-2 border-t border-border-subtle pt-3 sm:flex-row sm:items-center">
                    <input
                        type="text"
                        value={reason}
                        onChange={(e) => setReason(e.target.value)}
                        placeholder="Optional reason (e.g. rate_limit_429)"
                        className="flex-1 rounded-lg border border-border bg-bg-alt px-3 py-2 text-xs text-text-main placeholder:text-text-muted focus:border-primary focus:outline-none"
                    />
                    <button
                        type="button"
                        onClick={() => void onOptimize()}
                        disabled={rotating || optimizing}
                        className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-border bg-bg-alt px-4 py-2 text-xs font-semibold text-text-main transition-colors hover:border-primary/40 hover:text-primary disabled:opacity-50"
                    >
                        <Gauge className={`size-3.5 ${optimizing ? 'animate-pulse' : ''}`} />
                        {optimizing ? 'Probing...' : 'Optimize Fastest'}
                    </button>
                    <button
                        type="button"
                        onClick={() => void onRotate(reason.trim() || undefined)}
                        disabled={rotating || optimizing}
                        className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-primary px-4 py-2 text-xs font-semibold text-white transition-colors hover:bg-primary-hover disabled:opacity-50"
                    >
                        <RefreshCw className={`size-3.5 ${rotating ? 'animate-spin' : ''}`} />
                        {rotating ? 'Rotating...' : 'Rotate VPN Now'}
                    </button>
                </div>
            </div>

            {regionLatencies.length > 0 && (
                <div className="flex min-w-0 flex-col gap-3 rounded-[14px] border border-border-subtle bg-surface p-4">
                    <span className="text-xs font-semibold tracking-wider text-text-muted uppercase">
                        Region Latencies
                    </span>
                    <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
                        {regionLatencies.map((entry) => {
                            const isActive = entry.profile === profile;
                            return (
                                <div
                                    key={`${entry.region}-${entry.profile}`}
                                    title={entry.profile}
                                    className={`rounded-lg border px-2.5 py-2 font-mono text-[11px] ${
                                        isActive
                                            ? 'border-primary/40 bg-primary/10 text-primary'
                                            : 'border-border-subtle bg-bg-alt text-text-main'
                                    }`}
                                >
                                    <div className="flex items-center justify-between gap-1">
                                        <span className="font-semibold">{entry.region}</span>
                                        <span className={entry.reachable ? 'text-success' : 'text-danger'}>
                                            {entry.reachable && entry.latency_ms !== null
                                                ? `${entry.latency_ms} ms`
                                                : 'timeout'}
                                        </span>
                                    </div>
                                </div>
                            );
                        })}
                    </div>
                </div>
            )}

            <div className="flex min-w-0 flex-col gap-2.5 rounded-[14px] border border-border-subtle bg-surface p-4">
                <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                        <Terminal className="size-4 text-text-muted" />
                        <span className="text-xs font-semibold tracking-wider text-text-muted uppercase">
                            API Rotate Endpoint
                        </span>
                    </div>
                    <button
                        type="button"
                        onClick={() => void handleCopy()}
                        className="inline-flex items-center gap-1 rounded-md border border-border bg-bg-alt px-2.5 py-1 text-[11px] font-medium text-text-muted hover:text-text-main"
                    >
                        {copied ? <Check className="size-3 text-success" /> : <Copy className="size-3" />}
                        {copied ? 'Copied' : 'Copy'}
                    </button>
                </div>
                <pre className="custom-scrollbar overflow-x-auto rounded-lg border border-border-subtle bg-bg-alt p-3 font-mono text-[11px] text-text-main">
                    {API_ROTATE_CMD}
                </pre>
            </div>

            <div className="flex min-w-0 flex-col gap-3 rounded-[14px] border border-border-subtle bg-surface p-4">
                <span className="text-xs font-semibold tracking-wider text-text-muted uppercase">Rotation History</span>
                {rotations.length === 0 ? (
                    <p className="py-6 text-center text-xs text-text-muted">No VPN rotations recorded yet.</p>
                ) : (
                    <div className="custom-scrollbar overflow-x-auto">
                        <table className="w-full border-collapse text-xs">
                            <thead className="border-b border-border-subtle text-text-muted">
                                <tr>
                                    <th className="py-2 pr-3 text-left font-semibold">Time</th>
                                    <th className="px-2 py-2 text-left font-semibold">Reason</th>
                                    <th className="px-2 py-2 text-left font-semibold">Profile Change</th>
                                    <th className="py-2 pl-2 text-right font-semibold">IP Change</th>
                                </tr>
                            </thead>
                            <tbody className="divide-y divide-border-subtle/50 font-mono">
                                {rotations.map((entry, idx) => (
                                    <tr key={`${entry.ts}-${idx}`} className="hover:bg-surface-2/40">
                                        <td className="whitespace-nowrap py-2 pr-3 text-text-muted">
                                            {formatTimeAgo(entry.ts)}
                                        </td>
                                        <td className="px-2 py-2">
                                            <span className="rounded border border-primary/30 bg-primary/10 px-1.5 py-0.5 text-[10px] text-primary">
                                                {entry.reason || 'manual'}
                                            </span>
                                        </td>
                                        <td className="px-2 py-2 text-[11px] text-text-main">
                                            <span className="text-text-muted">{entry.old_profile || '—'}</span>
                                            {' → '}
                                            <span>{entry.new_profile || '—'}</span>
                                        </td>
                                        <td className="whitespace-nowrap py-2 pl-2 text-right text-[11px]">
                                            <span className="text-text-muted">{entry.old_ip || '—'}</span>
                                            {' → '}
                                            <span className="text-success">{entry.new_ip || '—'}</span>
                                        </td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    </div>
                )}
            </div>
        </div>
    );
}
