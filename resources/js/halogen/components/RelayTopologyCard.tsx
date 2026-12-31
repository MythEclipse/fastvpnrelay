import { ArrowRight, Globe, Laptop, Server, Shield } from 'lucide-react';
import type { UsageTotals, WatchdogStatus } from '../types';
import { formatBytes } from '../utils/format';

interface RelayTopologyCardProps {
    totals: UsageTotals;
    watchdog: WatchdogStatus | null;
}

export function RelayTopologyCard({ totals, watchdog }: RelayTopologyCardProps) {
    const exitIp = (watchdog?.exit_ip as string | undefined) || (watchdog?.ip as string | undefined);
    const regionLabel = watchdog?.active_region || (watchdog?.country as string | undefined);
    const locationLabel = watchdog?.active_location;
    const standbyCount = watchdog?.warm_standbys?.length ?? 0;
    const isBusy = totals.activeConnections > 0;

    return (
        <div className="flex min-w-0 flex-col gap-3 rounded-[14px] border border-border-subtle bg-surface p-4">
            <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold tracking-wider text-text-muted uppercase">Relay Topology</span>
                <span className="inline-flex items-center gap-1.5 font-mono text-[11px] text-text-muted">
                    <span
                        className={`inline-block size-2 rounded-full ${isBusy ? 'animate-pulse bg-success' : 'bg-primary/60'}`}
                    />
                    {isBusy
                        ? `${totals.activeConnections} active tunnel${totals.activeConnections === 1 ? '' : 's'}`
                        : 'Standby'}
                </span>
            </div>

            <div className="grid grid-cols-1 items-center gap-3 md:grid-cols-[1fr_auto_1fr_auto_1fr_auto_1fr]">
                <div className="flex items-center gap-3 rounded-[12px] border border-border-subtle bg-bg-alt px-3.5 py-3">
                    <div className="flex size-9 shrink-0 items-center justify-center rounded-lg bg-info/10 text-info">
                        <Laptop className="size-4" />
                    </div>
                    <div className="min-w-0">
                        <p className="truncate text-xs font-semibold text-text-main">Clients</p>
                        <p className="truncate font-mono text-[11px] text-text-muted">
                            {totals.publicNoAuth
                                ? `Public ${formatBytes(totals.publicBandwidthBps)}/s · ${totals.activeKeys} Auth`
                                : `${totals.activeKeys} Auth keys only`}
                        </p>
                    </div>
                </div>

                <ArrowRight className="mx-auto hidden size-4 text-primary/70 md:block" />

                <div
                    className={`flex items-center gap-3 rounded-[12px] border px-3.5 py-3 ${
                        isBusy
                            ? 'border-primary/60 bg-primary/10 shadow-[var(--shadow-warm)]'
                            : 'border-border-subtle bg-bg-alt'
                    }`}
                >
                    <div className="flex size-9 shrink-0 items-center justify-center rounded-lg bg-primary/15 text-primary">
                        <Server className="size-4" />
                    </div>
                    <div className="min-w-0">
                        <p className="truncate text-xs font-semibold text-text-main">FastVPN Relay</p>
                        <p className="truncate font-mono text-[11px] text-text-muted">TLS :18443 · SSRF Guard</p>
                    </div>
                </div>

                <ArrowRight className="mx-auto hidden size-4 text-primary/70 md:block" />

                <div className="flex items-center gap-3 rounded-[12px] border border-border-subtle bg-bg-alt px-3.5 py-3">
                    <div className="flex size-9 shrink-0 items-center justify-center rounded-lg bg-success/10 text-success">
                        <Shield className="size-4" />
                    </div>
                    <div className="min-w-0">
                        <p className="truncate text-xs font-semibold text-text-main">Native Rust VPN Exit</p>
                        <p className="truncate font-mono text-[11px] text-text-muted">
                            {exitIp
                                ? `${exitIp}${regionLabel ? ` · ${regionLabel}` : ''}${locationLabel ? ` ${locationLabel}` : ''}${standbyCount > 0 ? ` (+${standbyCount})` : ''}`
                                : 'Pure Rust Tunnel'}
                        </p>
                    </div>
                </div>

                <ArrowRight className="mx-auto hidden size-4 text-primary/70 md:block" />

                <div className="flex items-center gap-3 rounded-[12px] border border-border-subtle bg-bg-alt px-3.5 py-3">
                    <div className="flex size-9 shrink-0 items-center justify-center rounded-lg bg-warning/10 text-warning">
                        <Globe className="size-4" />
                    </div>
                    <div className="min-w-0">
                        <p className="truncate text-xs font-semibold text-text-main">Internet</p>
                        <p className="truncate font-mono text-[11px] text-text-muted">
                            {formatBytes(totals.totalBytes)} total
                        </p>
                    </div>
                </div>
            </div>
        </div>
    );
}
