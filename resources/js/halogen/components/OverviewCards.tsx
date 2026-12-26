import { Activity, ArrowDown, ArrowUp, Globe, ShieldCheck } from 'lucide-react';
import type { ReactNode } from 'react';
import type { UsageTotals, UsageTrends, WatchdogStatus } from '../types';
import { formatBytes, formatCount } from '../utils/format';
import { Sparkline } from './UsageChartsBits';

interface TrendCardProps {
    label: string;
    value: string;
    icon: ReactNode;
    tone?: string;
    stroke?: string;
    footnote: ReactNode;
    trend?: number[];
}

function TrendCard({ label, value, icon, tone = 'text-text-main', stroke, footnote, trend }: TrendCardProps) {
    return (
        <div className="flex min-w-0 flex-col gap-2 rounded-[14px] border border-border-subtle bg-surface p-3.5 transition-colors hover:border-border sm:p-4">
            <div className="flex items-center justify-between gap-2">
                <span className="truncate text-[11px] font-semibold tracking-wider text-text-muted uppercase">
                    {label}
                </span>
                <span className="shrink-0 text-text-subtle">{icon}</span>
            </div>

            <div className="flex items-baseline justify-between gap-2">
                <span className={`truncate text-xl font-bold tracking-tight sm:text-2xl ${tone}`} title={value}>
                    {value}
                </span>
            </div>

            {trend && trend.length >= 2 ? (
                <div className="my-0.5 h-6 w-full">
                    <Sparkline values={trend} height={24} stroke={stroke ?? 'var(--color-primary)'} />
                </div>
            ) : (
                <div className="my-0.5 flex h-6 w-full items-center">
                    <div className="h-[1px] w-full bg-border-subtle" />
                </div>
            )}

            <div className="mt-auto flex min-h-[1.25rem] items-center border-t border-border-subtle pt-1.5 text-[11px] text-text-muted">
                {footnote}
            </div>
        </div>
    );
}

interface OverviewCardsProps {
    totals: UsageTotals;
    trends: UsageTrends;
    watchdog: WatchdogStatus | null;
}

export function OverviewCards({ totals, trends, watchdog }: OverviewCardsProps) {
    const successRate = totals.totalRequests > 0 ? (totals.allowedRequests / totals.totalRequests) * 100 : 100;
    const exitIp = (watchdog?.exit_ip as string | undefined) || (watchdog?.ip as string | undefined);

    return (
        <div className="grid min-w-0 grid-cols-1 gap-2.5 sm:grid-cols-2 md:grid-cols-3 lg:grid-cols-5 sm:gap-3">
            <TrendCard
                label="Total Requests"
                value={formatCount(totals.totalRequests)}
                icon={<Globe className="size-4" />}
                trend={trends.requests}
                footnote={
                    <span className="font-mono">
                        <span className="text-success">{formatCount(totals.allowedRequests)}</span>
                        {' / '}
                        <span className="text-danger">{formatCount(totals.deniedRequests)}</span>
                        {' ok/denied'}
                    </span>
                }
            />
            <TrendCard
                label="Upload (In)"
                value={formatBytes(totals.bytesIn)}
                icon={<ArrowUp className="size-4" />}
                stroke="#6366f1"
                trend={trends.bytesIn}
                footnote={<span>Client → Upstream</span>}
            />
            <TrendCard
                label="Download (Out)"
                value={formatBytes(totals.bytesOut)}
                icon={<ArrowDown className="size-4" />}
                tone="text-success"
                stroke="var(--color-success)"
                trend={trends.bytesOut}
                footnote={<span>Upstream → Client</span>}
            />
            <TrendCard
                label="Active Tunnels"
                value={formatCount(totals.activeConnections)}
                icon={<Activity className="size-4" />}
                tone="text-primary"
                stroke="var(--color-primary)"
                trend={trends.allowed}
                footnote={
                    <span className="truncate font-mono">
                        {totals.activeKeys} keys ·{' '}
                        {totals.publicNoAuth ? `${formatBytes(totals.publicBandwidthBps)}/s pub` : 'auth only'}
                    </span>
                }
            />
            <TrendCard
                label="Success Rate"
                value={`${successRate.toFixed(1)}%`}
                icon={<ShieldCheck className="size-4" />}
                tone={successRate >= 90 ? 'text-success' : successRate >= 70 ? 'text-warning' : 'text-danger'}
                stroke="var(--color-warning)"
                trend={trends.denied}
                footnote={<span className="truncate font-mono">{exitIp ? `Exit ${exitIp}` : 'Watchdog idle'}</span>}
            />
        </div>
    );
}
