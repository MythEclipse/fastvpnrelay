import { Radio } from 'lucide-react';
import { useEffect, useState } from 'react';
import type { RecentRequestRow } from '../types';
import { formatBytes, formatTimeAgo } from '../utils/format';

function TimeAgo({ timestamp }: { timestamp: string }) {
    const [, setTick] = useState(0);
    useEffect(() => {
        const timer = setInterval(() => setTick((t) => t + 1), 1000);
        return () => clearInterval(timer);
    }, []);
    return <>{formatTimeAgo(timestamp)}</>;
}

interface LiveRequestStreamProps {
    requests: RecentRequestRow[];
    height?: number;
}

export function LiveRequestStream({ requests, height = 320 }: LiveRequestStreamProps) {
    return (
        <div
            className="flex min-w-0 flex-col overflow-hidden rounded-[14px] border border-border-subtle bg-surface"
            style={{ height }}
        >
            <div className="flex shrink-0 items-center justify-between gap-2 border-b border-border-subtle bg-bg-alt/60 px-4 py-2.5">
                <div className="flex min-w-0 items-center gap-2">
                    <Radio className="size-3.5 text-primary" />
                    <span className="truncate text-xs font-semibold tracking-wider text-text-muted uppercase">
                        Live Requests Stream
                    </span>
                </div>
                <div className="flex shrink-0 items-center gap-2">
                    <span className="inline-block size-1.5 animate-pulse rounded-full bg-success" />
                    <span className="font-mono text-[11px] text-text-muted">{requests.length} logged</span>
                </div>
            </div>

            {requests.length === 0 ? (
                <div className="flex flex-1 items-center justify-center px-4 text-center text-sm text-text-muted">
                    No requests logged for this timeframe yet.
                </div>
            ) : (
                <div className="custom-scrollbar flex-1 overflow-auto">
                    <table className="w-full border-collapse text-xs">
                        <thead className="sticky top-0 z-10 border-b border-border-subtle bg-surface/95 backdrop-blur-xs">
                            <tr>
                                <th className="w-8 py-2 pl-4 pr-1 text-center font-semibold text-text-muted">St</th>
                                <th className="px-2 py-2 text-left font-semibold text-text-muted">
                                    Destination &amp; Key
                                </th>
                                <th className="px-2 py-2 text-right font-semibold text-text-muted whitespace-nowrap">
                                    Bytes (In / Out)
                                </th>
                                <th className="py-2 pl-2 pr-4 text-right font-semibold text-text-muted whitespace-nowrap">
                                    Time
                                </th>
                            </tr>
                        </thead>
                        <tbody className="divide-y divide-border-subtle/60">
                            {requests.map((r) => {
                                const isPublic = r.keyName === 'public';
                                return (
                                    <tr key={r.id} className="transition-colors hover:bg-surface-2/40">
                                        <td className="py-2 pl-4 pr-1 text-center align-middle">
                                            <span
                                                className={`inline-block size-2 rounded-full ${
                                                    r.allowed ? 'bg-success' : 'bg-danger'
                                                }`}
                                                title={r.allowed ? 'Allowed' : r.reason || 'Denied'}
                                            />
                                        </td>
                                        <td className="min-w-0 px-2 py-2 align-middle font-mono">
                                            <div className="flex flex-wrap items-center gap-1.5">
                                                <span className="truncate font-medium text-text-main">
                                                    {r.host}:{r.port}
                                                </span>
                                                <span className="rounded border border-border-subtle bg-surface-2 px-1 py-0.5 text-[9px] uppercase text-text-muted">
                                                    {r.method}
                                                </span>
                                                <span
                                                    className={`rounded border px-1.5 py-0.5 text-[9px] ${
                                                        isPublic
                                                            ? 'border-warning/30 bg-warning/10 text-warning'
                                                            : 'border-primary/30 bg-primary/10 text-primary'
                                                    }`}
                                                >
                                                    {r.keyName}
                                                </span>
                                                {!r.allowed && r.reason && (
                                                    <span className="rounded border border-danger/30 bg-danger/10 px-1.5 py-0.5 text-[9px] text-danger">
                                                        {r.reason}
                                                    </span>
                                                )}
                                            </div>
                                        </td>
                                        <td className="whitespace-nowrap px-2 py-2 text-right align-middle font-mono text-[11px]">
                                            <span className="text-text-main">{formatBytes(r.bytesIn)}↑</span>{' '}
                                            <span className="text-success">{formatBytes(r.bytesOut)}↓</span>
                                        </td>
                                        <td className="whitespace-nowrap py-2 pl-2 pr-4 text-right align-middle font-mono text-[11px] text-text-muted">
                                            <TimeAgo timestamp={r.createdAt} />
                                        </td>
                                    </tr>
                                );
                            })}
                        </tbody>
                    </table>
                </div>
            )}
        </div>
    );
}
