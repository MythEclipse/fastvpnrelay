import type { CustomPageProps } from '@halogenhq/core';
import { AlertTriangle, Pause, Play, RefreshCw } from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { LiveRequestStream } from '../components/LiveRequestStream';
import { OverviewCards } from '../components/OverviewCards';
import { RelayTopologyCard } from '../components/RelayTopologyCard';
import { TopBreakdownCharts } from '../components/TopBreakdownCharts';
import { TrafficAreaChart } from '../components/TrafficAreaChart';
import { UsageBreakdownTable } from '../components/UsageBreakdownTable';
import { ActivityHeatmap } from '../components/UsageChartsBits';
import { VpnRotationPanel } from '../components/VpnRotationPanel';
import type { UsagePeriod, UsageStatsPayload } from '../types';
import { bucketTimestampsByDowHour, formatCount, getCsrfToken } from '../utils/format';

type TabKey = 'overview' | 'stream' | 'breakdown' | 'rotation' | 'errors';

const TABS: { value: TabKey; label: string }[] = [
    { value: 'overview', label: 'Overview' },
    { value: 'stream', label: 'Live Stream' },
    { value: 'breakdown', label: 'By Key & Host' },
    { value: 'rotation', label: 'Rotation' },
    { value: 'errors', label: 'Errors' },
];

const PERIODS: { value: UsagePeriod; label: string }[] = [
    { value: 'today', label: 'Today' },
    { value: '24h', label: '24h' },
    { value: '7d', label: '7D' },
    { value: '30d', label: '30D' },
    { value: 'all', label: 'All' },
];

interface DashboardPageProps {
    initialPeriod?: UsagePeriod;
}

export default function RelayDashboardPage({ props }: CustomPageProps<DashboardPageProps>) {
    const [tab, setTab] = useState<TabKey>('overview');
    const [period, setPeriod] = useState<UsagePeriod>(props?.initialPeriod ?? '24h');
    const [stats, setStats] = useState<UsageStatsPayload | null>(null);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<string | null>(null);
    const [live, setLive] = useState(true);
    const [rotating, setRotating] = useState(false);
    const [optimizing, setOptimizing] = useState(false);
    const [notice, setNotice] = useState<{ ok: boolean; text: string } | null>(null);

    const abortRef = useRef<AbortController | null>(null);

    const fetchStats = useCallback(async (selectedPeriod: UsagePeriod, initial = false) => {
        abortRef.current?.abort();
        const controller = new AbortController();
        abortRef.current = controller;
        if (initial) setLoading(true);
        try {
            const res = await fetch(`/admin/api/usage-stats?period=${encodeURIComponent(selectedPeriod)}`, {
                credentials: 'same-origin',
                cache: 'no-store',
                headers: { Accept: 'application/json' },
                signal: controller.signal,
            });
            if (!res.ok) {
                throw new Error(`HTTP ${res.status}`);
            }
            const data = (await res.json()) as UsageStatsPayload;
            if (abortRef.current === controller) {
                setStats(data);
                setError(null);
            }
        } catch (err) {
            if (err instanceof DOMException && err.name === 'AbortError') return;
            setError(err instanceof Error ? err.message : 'Failed to load usage stats');
        } finally {
            if (abortRef.current === controller) {
                setLoading(false);
            }
        }
    }, []);

    useEffect(() => {
        void fetchStats(period, stats === null);
        return () => abortRef.current?.abort();
    }, [period, fetchStats]);

    useEffect(() => {
        if (!live) return undefined;
        const timer = setInterval(() => {
            if (typeof document !== 'undefined' && document.hidden) return;
            void fetchStats(period, false);
        }, 5000);
        return () => clearInterval(timer);
    }, [live, period, fetchStats]);

    const handleRotateVpn = async (reason?: string, target?: { profile?: string; region?: string }) => {
        if (rotating) return;
        setRotating(true);
        setNotice(null);
        try {
            const xsrf = getCsrfToken();
            const payload: Record<string, string> = {};
            if (reason) payload.reason = reason;
            if (target?.profile) payload.profile = target.profile;
            else if (target?.region) payload.region = target.region;
            const res = await fetch('/admin/api/rotate-vpn', {
                method: 'POST',
                credentials: 'same-origin',
                headers: {
                    Accept: 'application/json',
                    'Content-Type': 'application/json',
                    ...(xsrf ? { 'X-XSRF-TOKEN': xsrf } : {}),
                },
                body: JSON.stringify(payload),
            });
            const data = (await res.json()) as {
                ok: boolean;
                message: string;
                watchdog?: UsageStatsPayload['watchdog'];
            };
            setNotice({ ok: data.ok, text: data.message });
            if (data.watchdog) {
                setStats((prev) => (prev ? { ...prev, watchdog: data.watchdog ?? prev.watchdog } : prev));
            }
            void fetchStats(period, false);
        } catch (err) {
            setNotice({ ok: false, text: err instanceof Error ? err.message : 'Rotation request failed' });
        } finally {
            setRotating(false);
        }
    };

    const handleOptimizeVpn = async () => {
        if (optimizing || rotating) return;
        setOptimizing(true);
        setNotice(null);
        try {
            const xsrf = getCsrfToken();
            const res = await fetch('/admin/api/optimize-vpn', {
                method: 'POST',
                credentials: 'same-origin',
                headers: {
                    Accept: 'application/json',
                    'Content-Type': 'application/json',
                    ...(xsrf ? { 'X-XSRF-TOKEN': xsrf } : {}),
                },
                body: JSON.stringify({ reason: 'halogen-optimize' }),
            });
            const data = (await res.json()) as {
                ok: boolean;
                message: string;
                watchdog?: UsageStatsPayload['watchdog'];
            };
            setNotice({ ok: data.ok, text: data.message });
            if (data.watchdog) {
                setStats((prev) => (prev ? { ...prev, watchdog: data.watchdog ?? prev.watchdog } : prev));
            }
            void fetchStats(period, false);
        } catch (err) {
            setNotice({ ok: false, text: err instanceof Error ? err.message : 'Optimization request failed' });
        } finally {
            setOptimizing(false);
        }
    };

    const heat = useMemo(
        () => (stats?.heatTimestamps?.length ? bucketTimestampsByDowHour(stats.heatTimestamps) : null),
        [stats?.heatTimestamps],
    );

    return (
        <div className="flex min-w-0 flex-col gap-5 pb-8">
            <div className="flex flex-col flex-wrap gap-3 sm:flex-row sm:items-center sm:justify-between">
                <div className="grid grid-cols-2 gap-1 rounded-lg border border-border bg-bg-alt p-1 sm:flex">
                    {TABS.map((t) => (
                        <button
                            key={t.value}
                            type="button"
                            onClick={() => setTab(t.value)}
                            className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
                                tab === t.value
                                    ? 'bg-primary text-white shadow-sm'
                                    : 'text-text-muted hover:bg-surface-2 hover:text-text-main'
                            }`}
                        >
                            {t.label}
                        </button>
                    ))}
                </div>

                <div className="flex flex-wrap items-center gap-2">
                    <div className="grid grid-cols-5 gap-1 rounded-lg border border-border bg-bg-alt p-1 sm:flex">
                        {PERIODS.map((p) => (
                            <button
                                key={p.value}
                                type="button"
                                onClick={() => setPeriod(p.value)}
                                className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors ${
                                    period === p.value
                                        ? 'bg-primary text-white shadow-sm'
                                        : 'text-text-muted hover:bg-surface-2 hover:text-text-main'
                                }`}
                            >
                                {p.label}
                            </button>
                        ))}
                    </div>

                    <button
                        type="button"
                        onClick={() => setLive((v) => !v)}
                        className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition-colors ${
                            live
                                ? 'border-success/30 bg-success/10 text-success'
                                : 'border-border bg-surface text-text-muted hover:text-text-main'
                        }`}
                    >
                        {live ? <Pause className="size-3" /> : <Play className="size-3" />}
                        {live ? 'Live 5s' : 'Paused'}
                    </button>

                    <button
                        type="button"
                        onClick={() => void handleRotateVpn()}
                        disabled={rotating}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-primary/40 bg-primary/10 px-3 py-1.5 text-xs font-medium text-primary transition-colors hover:bg-primary hover:text-white disabled:opacity-50"
                    >
                        <RefreshCw className={`size-3.5 ${rotating ? 'animate-spin' : ''}`} />
                        {rotating ? 'Rotating...' : 'Rotate VPN'}
                    </button>
                </div>
            </div>

            {notice && (
                <div
                    className={`rounded-lg border px-3.5 py-2 text-xs font-medium ${
                        notice.ok
                            ? 'border-success/30 bg-success/10 text-success'
                            : 'border-danger/30 bg-danger/10 text-danger'
                    }`}
                >
                    {notice.text}
                </div>
            )}

            {error && !stats && (
                <div className="rounded-[14px] border border-danger/30 bg-danger/10 p-6 text-center text-sm text-danger">
                    Failed to load usage statistics ({error}).
                </div>
            )}

            {loading && !stats && (
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
                    {Array.from({ length: 5 }, (_, i) => (
                        <div
                            key={i}
                            className="h-[132px] animate-pulse rounded-[14px] border border-border-subtle bg-surface"
                        />
                    ))}
                </div>
            )}

            {stats && (
                <>
                    {tab === 'overview' && (
                        <>
                            <OverviewCards totals={stats.totals} trends={stats.trends} watchdog={stats.watchdog} />
                            <RelayTopologyCard totals={stats.totals} watchdog={stats.watchdog} />
                            <LiveRequestStream requests={stats.recentRequests} height={300} />
                            <TrafficAreaChart series={stats.series} />
                            {heat && heat.total > 0 && (
                                <div className="flex min-w-0 flex-col gap-3 rounded-[14px] border border-border-subtle bg-surface p-4">
                                    <span className="text-xs font-semibold tracking-wider text-text-muted uppercase">
                                        Activity Heatmap
                                    </span>
                                    <ActivityHeatmap grid={heat.grid} max={heat.max} />
                                    <span className="text-[11px] text-text-muted">
                                        Requests by weekday and hour in local time · {formatCount(heat.total)} logged
                                    </span>
                                </div>
                            )}
                            <TopBreakdownCharts byKey={stats.byKey} byHost={stats.byHost} />
                        </>
                    )}

                    {tab === 'stream' && <LiveRequestStream requests={stats.recentRequests} height={540} />}

                    {tab === 'breakdown' && <UsageBreakdownTable byKey={stats.byKey} byHost={stats.byHost} />}

                    {tab === 'rotation' && (
                        <VpnRotationPanel
                            totals={stats.totals}
                            watchdog={stats.watchdog}
                            rotating={rotating}
                            optimizing={optimizing}
                            onRotate={handleRotateVpn}
                            onOptimize={handleOptimizeVpn}
                        />
                    )}

                    {tab === 'errors' && (
                        <div className="flex min-w-0 flex-col gap-3 rounded-[14px] border border-border-subtle bg-surface p-4">
                            <div className="flex items-center gap-2">
                                <AlertTriangle className="size-4 text-warning" />
                                <span className="text-xs font-semibold tracking-wider text-text-muted uppercase">
                                    Denied &amp; Error Breakdown
                                </span>
                            </div>
                            <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
                                <div className="rounded-lg border border-border-subtle bg-bg-alt p-3">
                                    <p className="text-[10px] font-semibold tracking-wider text-text-muted uppercase">
                                        Live Auth Denied
                                    </p>
                                    <p className="mt-1 font-mono text-lg font-bold text-danger">
                                        {formatCount(stats.totals.deniedAuth)}
                                    </p>
                                </div>
                                <div className="rounded-lg border border-border-subtle bg-bg-alt p-3">
                                    <p className="text-[10px] font-semibold tracking-wider text-text-muted uppercase">
                                        Live Rate Limited
                                    </p>
                                    <p className="mt-1 font-mono text-lg font-bold text-warning">
                                        {formatCount(stats.totals.deniedRate)}
                                    </p>
                                </div>
                                <div className="rounded-lg border border-border-subtle bg-bg-alt p-3">
                                    <p className="text-[10px] font-semibold tracking-wider text-text-muted uppercase">
                                        Live Policy Blocked
                                    </p>
                                    <p className="mt-1 font-mono text-lg font-bold text-text-main">
                                        {formatCount(stats.totals.deniedPolicy)}
                                    </p>
                                </div>
                                <div className="rounded-lg border border-border-subtle bg-bg-alt p-3">
                                    <p className="text-[10px] font-semibold tracking-wider text-text-muted uppercase">
                                        Upstream Errors
                                    </p>
                                    <p className="mt-1 font-mono text-lg font-bold text-danger">
                                        {formatCount(stats.totals.upstreamErrors)}
                                    </p>
                                </div>
                            </div>

                            {stats.errorBreakdown.length === 0 ? (
                                <p className="py-8 text-center text-xs text-text-muted">
                                    No denied requests recorded in this period.
                                </p>
                            ) : (
                                <div className="divide-y divide-border-subtle/60 rounded-lg border border-border-subtle">
                                    {stats.errorBreakdown.map((item) => (
                                        <div
                                            key={item.reason}
                                            className="flex items-center justify-between px-3.5 py-2.5 text-xs"
                                        >
                                            <span className="font-mono text-text-main">{item.reason}</span>
                                            <span className="rounded border border-danger/30 bg-danger/10 px-2 py-0.5 font-mono text-[11px] font-semibold text-danger">
                                                {formatCount(item.count)}
                                            </span>
                                        </div>
                                    ))}
                                </div>
                            )}
                        </div>
                    )}
                </>
            )}
        </div>
    );
}
