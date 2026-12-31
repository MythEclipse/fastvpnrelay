import { Check, Copy, Gauge, RefreshCw, Shield, Terminal, X } from 'lucide-react';
import { useMemo, useState } from 'react';
import type { RegionGroup, UsageTotals, WatchdogStatus } from '../types';
import { formatTimeAgo } from '../utils/format';

interface VpnRotationPanelProps {
    totals: UsageTotals;
    watchdog: WatchdogStatus | null;
    rotating: boolean;
    optimizing: boolean;
    onRotate: (reason?: string, target?: { profile?: string; region?: string }) => Promise<void>;
    onOptimize: () => Promise<void>;
}

type RegionFilterMode = 'all' | 'multi' | 'reachable' | 'physical';

const FILTER_MODES: { value: RegionFilterMode; label: string }[] = [
    { value: 'all', label: 'All' },
    { value: 'multi', label: 'Multi-sub' },
    { value: 'reachable', label: 'Reachable' },
    { value: 'physical', label: 'Physical' },
];

const API_ROTATE_CMD = `# Public (no key required when public_no_auth = true; respects cooldown)
curl -X POST https://relay.asepharyana.my.id/api/rotate \\
  -H "Content-Type: application/json" \\
  -d '{"reason":"manual"}'

# Optional: with relay API key
# -H "Authorization: Bearer $RELAY_TOKEN"`;

function formatActiveLabel(watchdog: WatchdogStatus | null): string {
    const region = watchdog?.active_region;
    const location = watchdog?.active_location;
    const transport = watchdog?.active_transport;
    if (region && location) {
        return `${region} · ${location}${transport ? ` · ${transport}` : ''}`;
    }
    return watchdog?.profile || '—';
}

export function VpnRotationPanel({
    totals,
    watchdog,
    rotating,
    optimizing,
    onRotate,
    onOptimize,
}: VpnRotationPanelProps) {
    const [reason, setReason] = useState('');
    const [regionFilter, setRegionFilter] = useState('');
    const [filterMode, setFilterMode] = useState<RegionFilterMode>('all');
    const [selectedRegionCode, setSelectedRegionCode] = useState<string | null>(null);
    const [copied, setCopied] = useState(false);

    const exitIp = watchdog?.exit_ip || watchdog?.ip || '—';
    const hostIp = watchdog?.host_ip || '—';
    const profile = watchdog?.profile || '—';
    const activeLabel = formatActiveLabel(watchdog);
    const latencyMs = typeof watchdog?.latency_ms === 'number' ? watchdog.latency_ms : null;
    const regionLatencies = watchdog?.region_latencies ?? [];
    const regionGroups = watchdog?.regions ?? [];
    const profilesAvailable = typeof watchdog?.profiles_available === 'number' ? watchdog.profiles_available : 0;
    const regionsAvailable =
        typeof watchdog?.regions_available === 'number'
            ? watchdog.regions_available
            : regionGroups.length || regionLatencies.length;
    const totalSubLocations = useMemo(() => regionGroups.reduce((acc, g) => acc + g.sub_count, 0), [regionGroups]);
    const warmStandbys = watchdog?.warm_standbys ?? [];
    const warmRegionsSet = useMemo(
        () => new Set(warmStandbys.map((s) => s.region).filter((r): r is string => Boolean(r))),
        [warmStandbys],
    );
    const warmPoolTarget = typeof watchdog?.warm_pool_target === 'number' ? watchdog.warm_pool_target : 0;
    const activeRegionsCount = typeof watchdog?.active_regions_count === 'number' ? watchdog.active_regions_count : 0;
    const isRotating = watchdog?.rotating === true;

    const normalizedFilter = regionFilter.trim().toLowerCase();
    const filteredGroups = useMemo(() => {
        return regionGroups.filter((group) => {
            if (filterMode === 'multi' && group.sub_count <= 1) return false;
            if (filterMode === 'reachable' && !group.reachable) return false;
            if (filterMode === 'physical' && group.all_virtual) return false;
            if (!normalizedFilter) return true;
            if (group.region.toLowerCase().includes(normalizedFilter)) return true;
            if (group.best_location.toLowerCase().includes(normalizedFilter)) return true;
            return group.locations.some(
                (loc) =>
                    loc.location.toLowerCase().includes(normalizedFilter) ||
                    loc.best_profile.toLowerCase().includes(normalizedFilter),
            );
        });
    }, [regionGroups, filterMode, normalizedFilter]);

    const filteredFallback = normalizedFilter
        ? regionLatencies.filter(
              (entry) =>
                  entry.region.toLowerCase().includes(normalizedFilter) ||
                  entry.profile.toLowerCase().includes(normalizedFilter),
          )
        : regionLatencies;

    const selectedGroup: RegionGroup | null = useMemo(
        () => (selectedRegionCode ? (regionGroups.find((g) => g.region === selectedRegionCode) ?? null) : null),
        [regionGroups, selectedRegionCode],
    );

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
                    <div className="flex items-center gap-2">
                        {isRotating && (
                            <span className="inline-flex items-center gap-1.5 rounded-full border border-primary/30 bg-primary/10 px-2.5 py-0.5 font-mono text-[11px] font-medium text-primary">
                                <RefreshCw className="size-3 animate-spin" />
                                Rotating
                            </span>
                        )}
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
                            {activeLabel}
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
                            {warmPoolTarget > 0 ? ` · Pool ${activeRegionsCount}/${warmPoolTarget}` : ''}
                        </p>
                    </div>
                </div>

                {warmStandbys.length > 0 && (
                    <div className="flex flex-wrap items-center gap-1.5 border-t border-border-subtle pt-3 font-mono text-[11px]">
                        <span className="text-[10px] font-semibold tracking-wider text-text-muted uppercase">
                            Warm Standbys:
                        </span>
                        {warmStandbys.map((s) => {
                            const label =
                                s.region && s.location
                                    ? `${s.region} · ${s.location}${s.transport ? ` (${s.transport})` : ''}`
                                    : (s.region ?? s.profile);
                            return (
                                <span
                                    key={s.profile}
                                    title={`${s.profile}${s.exit_ip ? ` (${s.exit_ip})` : ''}`}
                                    className="rounded-md border border-success/30 bg-success/10 px-2 py-0.5 text-success"
                                >
                                    {label}
                                    {s.exit_ip ? ` · ${s.exit_ip}` : ''}
                                </span>
                            );
                        })}
                    </div>
                )}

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

            {regionGroups.length > 0 ? (
                <div className="flex min-w-0 flex-col gap-3 rounded-[14px] border border-border-subtle bg-surface p-4">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="text-xs font-semibold tracking-wider text-text-muted uppercase">
                            Regions ({regionsAvailable} regions
                            {totalSubLocations > 0 ? ` · ${totalSubLocations} locations` : ''}
                            {profilesAvailable > 0 ? ` · ${profilesAvailable} profiles` : ''})
                        </span>
                        <div className="flex flex-wrap items-center gap-2">
                            <div className="flex rounded-md border border-border bg-bg-alt p-0.5 text-[11px]">
                                {FILTER_MODES.map((m) => (
                                    <button
                                        key={m.value}
                                        type="button"
                                        onClick={() => setFilterMode(m.value)}
                                        className={`rounded px-2 py-0.5 font-medium transition-colors ${
                                            filterMode === m.value
                                                ? 'bg-primary text-white'
                                                : 'text-text-muted hover:text-text-main'
                                        }`}
                                    >
                                        {m.label}
                                    </button>
                                ))}
                            </div>
                            <input
                                type="text"
                                value={regionFilter}
                                onChange={(e) => setRegionFilter(e.target.value)}
                                placeholder="Search region or city..."
                                className="w-48 rounded-md border border-border bg-bg-alt px-2.5 py-1 text-[11px] text-text-main placeholder:text-text-muted focus:border-primary focus:outline-none"
                            />
                        </div>
                    </div>

                    {selectedGroup && (
                        <div className="flex flex-col gap-2.5 rounded-xl border border-primary/30 bg-bg-alt p-3">
                            <div className="flex flex-wrap items-center justify-between gap-2">
                                <div className="flex items-center gap-2">
                                    <span className="font-mono text-sm font-bold text-primary">
                                        {selectedGroup.region}
                                    </span>
                                    <span className="font-mono text-[11px] text-text-muted">
                                        {selectedGroup.sub_count} location
                                        {selectedGroup.sub_count === 1 ? '' : 's'} · {selectedGroup.profile_count}{' '}
                                        profiles
                                    </span>
                                </div>
                                <div className="flex items-center gap-2">
                                    <button
                                        type="button"
                                        disabled={rotating || optimizing}
                                        onClick={() =>
                                            void onRotate(`panel_region:${selectedGroup.region}`, {
                                                region: selectedGroup.region,
                                            })
                                        }
                                        className="rounded-md bg-primary px-2.5 py-1 text-[11px] font-semibold text-white transition-colors hover:bg-primary-hover disabled:opacity-50"
                                    >
                                        Use Fastest in {selectedGroup.region}
                                    </button>
                                    <button
                                        type="button"
                                        onClick={() => setSelectedRegionCode(null)}
                                        className="rounded-md border border-border p-1 text-text-muted hover:text-text-main"
                                        aria-label="Close sub-locations"
                                    >
                                        <X className="size-3.5" />
                                    </button>
                                </div>
                            </div>

                            <div className="custom-scrollbar grid max-h-56 grid-cols-1 gap-1.5 overflow-y-auto pr-1 sm:grid-cols-2 lg:grid-cols-3">
                                {selectedGroup.locations.map((loc) => {
                                    const isLocActive =
                                        profile === loc.tcp_profile ||
                                        profile === loc.udp_profile ||
                                        profile === loc.best_profile;
                                    return (
                                        <div
                                            key={loc.location}
                                            className={`flex items-center justify-between gap-2 rounded-lg border px-2.5 py-1.5 text-[11px] ${
                                                isLocActive
                                                    ? 'border-primary/40 bg-primary/10'
                                                    : 'border-border-subtle bg-surface'
                                            }`}
                                        >
                                            <div className="min-w-0">
                                                <div className="flex items-center gap-1.5">
                                                    <span className="truncate font-medium text-text-main">
                                                        {loc.location}
                                                    </span>
                                                    {loc.is_virtual && (
                                                        <span className="rounded border border-warning/30 bg-warning/10 px-1 py-0 text-[9px] text-warning">
                                                            Virtual
                                                        </span>
                                                    )}
                                                </div>
                                            </div>
                                            <div className="flex shrink-0 items-center gap-1 font-mono text-[10px]">
                                                {loc.tcp_profile && (
                                                    <button
                                                        type="button"
                                                        disabled={rotating || optimizing}
                                                        title={loc.tcp_profile}
                                                        onClick={() =>
                                                            void onRotate('panel_profile', {
                                                                profile: loc.tcp_profile ?? undefined,
                                                            })
                                                        }
                                                        className={`rounded border px-1.5 py-0.5 transition-colors disabled:opacity-50 ${
                                                            profile === loc.tcp_profile
                                                                ? 'border-primary bg-primary text-white'
                                                                : 'border-border bg-bg-alt text-text-main hover:border-primary/50 hover:text-primary'
                                                        }`}
                                                    >
                                                        TCP{' '}
                                                        {loc.tcp_latency_ms !== null ? `${loc.tcp_latency_ms}ms` : ''}
                                                    </button>
                                                )}
                                                {loc.udp_profile && (
                                                    <button
                                                        type="button"
                                                        disabled={rotating || optimizing}
                                                        title={loc.udp_profile}
                                                        onClick={() =>
                                                            void onRotate('panel_profile', {
                                                                profile: loc.udp_profile ?? undefined,
                                                            })
                                                        }
                                                        className={`rounded border px-1.5 py-0.5 transition-colors disabled:opacity-50 ${
                                                            profile === loc.udp_profile
                                                                ? 'border-primary bg-primary text-white'
                                                                : 'border-border bg-bg-alt text-text-main hover:border-primary/50 hover:text-primary'
                                                        }`}
                                                    >
                                                        UDP{' '}
                                                        {loc.udp_latency_ms !== null ? `${loc.udp_latency_ms}ms` : ''}
                                                    </button>
                                                )}
                                            </div>
                                        </div>
                                    );
                                })}
                            </div>
                        </div>
                    )}

                    <div className="custom-scrollbar grid max-h-72 grid-cols-2 gap-2 overflow-y-auto pr-1 sm:grid-cols-3 lg:grid-cols-5">
                        {filteredGroups.map((group) => {
                            const isActive = watchdog?.active_region === group.region;
                            const isWarm = !isActive && warmRegionsSet.has(group.region);
                            const isSelected = selectedRegionCode === group.region;
                            return (
                                <button
                                    key={group.region}
                                    type="button"
                                    onClick={() =>
                                        setSelectedRegionCode((prev) => (prev === group.region ? null : group.region))
                                    }
                                    title={`${group.region} — ${group.best_location} (${group.profile_count} profiles)`}
                                    className={`flex flex-col gap-1 rounded-lg border px-2.5 py-2 text-left font-mono text-[11px] transition-colors ${
                                        isSelected
                                            ? 'border-primary bg-primary/15 text-primary'
                                            : isActive
                                              ? 'border-primary/40 bg-primary/10 text-primary'
                                              : isWarm
                                                ? 'border-success/30 bg-success/5 text-text-main hover:border-success/60'
                                                : 'border-border-subtle bg-bg-alt text-text-main hover:border-border'
                                    }`}
                                >
                                    <div className="flex w-full items-center justify-between gap-1">
                                        <span className="font-bold">{group.region}</span>
                                        <span
                                            className={
                                                group.reachable
                                                    ? 'text-[10px] text-success'
                                                    : 'text-[10px] text-text-muted'
                                            }
                                        >
                                            {group.reachable && group.latency_ms !== null
                                                ? `${group.latency_ms} ms`
                                                : '—'}
                                        </span>
                                    </div>
                                    <div className="flex w-full items-center justify-between gap-1 text-[10px] text-text-muted">
                                        <span className="truncate">{group.best_location}</span>
                                        {group.sub_count > 1 && (
                                            <span className="shrink-0 rounded border border-border px-1 text-[9px]">
                                                {group.sub_count} subs
                                            </span>
                                        )}
                                    </div>
                                </button>
                            );
                        })}
                    </div>
                </div>
            ) : (
                regionLatencies.length > 0 && (
                    <div className="flex min-w-0 flex-col gap-3 rounded-[14px] border border-border-subtle bg-surface p-4">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="text-xs font-semibold tracking-wider text-text-muted uppercase">
                                Region Latencies ({regionsAvailable} regions
                                {profilesAvailable > 0 ? ` · ${profilesAvailable} profiles` : ''})
                            </span>
                            <input
                                type="text"
                                value={regionFilter}
                                onChange={(e) => setRegionFilter(e.target.value)}
                                placeholder="Filter region (e.g. SG, US)"
                                className="w-48 rounded-md border border-border bg-bg-alt px-2.5 py-1 text-[11px] text-text-main placeholder:text-text-muted focus:border-primary focus:outline-none"
                            />
                        </div>
                        <div className="custom-scrollbar grid max-h-72 grid-cols-2 gap-2 overflow-y-auto pr-1 sm:grid-cols-3 lg:grid-cols-6">
                            {filteredFallback.map((entry) => {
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
                )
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
