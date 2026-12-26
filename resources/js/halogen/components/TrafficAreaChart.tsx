import { useState } from 'react';
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import type { UsageSeriesPoint } from '../types';
import { formatBytes, formatCount } from '../utils/format';

type ChartMode = 'bandwidth' | 'requests' | 'status';

const MODES: { value: ChartMode; label: string }[] = [
    { value: 'bandwidth', label: 'Bandwidth' },
    { value: 'requests', label: 'Requests' },
    { value: 'status', label: 'Allowed / Denied' },
];

interface TrafficAreaChartProps {
    series: UsageSeriesPoint[];
}

export function TrafficAreaChart({ series }: TrafficAreaChartProps) {
    const [mode, setMode] = useState<ChartMode>('bandwidth');

    return (
        <div className="flex min-w-0 flex-col gap-3 rounded-[14px] border border-border-subtle bg-surface p-4">
            <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
                <span className="text-xs font-semibold tracking-wider text-text-muted uppercase">
                    Traffic Over Time
                </span>
                <div className="grid grid-cols-3 gap-1 rounded-lg border border-border bg-bg-alt p-1 sm:flex">
                    {MODES.map((m) => (
                        <button
                            key={m.value}
                            type="button"
                            onClick={() => setMode(m.value)}
                            className={`rounded-md px-3 py-1 text-xs font-medium transition-colors ${
                                mode === m.value
                                    ? 'bg-primary text-white shadow-sm'
                                    : 'text-text-muted hover:bg-surface-2 hover:text-text-main'
                            }`}
                        >
                            {m.label}
                        </button>
                    ))}
                </div>
            </div>

            {series.length === 0 ? (
                <div className="flex h-[240px] items-center justify-center text-sm text-text-muted">
                    No traffic recorded for this period.
                </div>
            ) : (
                <div className="h-[240px] w-full min-w-0">
                    <ResponsiveContainer width="100%" height="100%">
                        <AreaChart data={series} margin={{ top: 8, right: 12, left: 0, bottom: 0 }}>
                            <defs>
                                <linearGradient id="fvrCoral" x1="0" y1="0" x2="0" y2="1">
                                    <stop offset="5%" stopColor="#e56a4a" stopOpacity={0.32} />
                                    <stop offset="95%" stopColor="#e56a4a" stopOpacity={0} />
                                </linearGradient>
                                <linearGradient id="fvrGreen" x1="0" y1="0" x2="0" y2="1">
                                    <stop offset="5%" stopColor="#22c55e" stopOpacity={0.28} />
                                    <stop offset="95%" stopColor="#22c55e" stopOpacity={0} />
                                </linearGradient>
                                <linearGradient id="fvrIndigo" x1="0" y1="0" x2="0" y2="1">
                                    <stop offset="5%" stopColor="#6366f1" stopOpacity={0.28} />
                                    <stop offset="95%" stopColor="#6366f1" stopOpacity={0} />
                                </linearGradient>
                                <linearGradient id="fvrRed" x1="0" y1="0" x2="0" y2="1">
                                    <stop offset="5%" stopColor="#ef4444" stopOpacity={0.28} />
                                    <stop offset="95%" stopColor="#ef4444" stopOpacity={0} />
                                </linearGradient>
                            </defs>
                            <CartesianGrid strokeDasharray="3 3" stroke="var(--color-border-subtle)" />
                            <XAxis
                                dataKey="label"
                                stroke="var(--color-text-muted)"
                                fontSize={11}
                                tickLine={false}
                                axisLine={false}
                            />
                            <YAxis
                                stroke="var(--color-text-muted)"
                                fontSize={11}
                                tickLine={false}
                                axisLine={false}
                                width={64}
                                tickFormatter={(v: number) => (mode === 'bandwidth' ? formatBytes(v) : formatCount(v))}
                            />
                            <Tooltip
                                contentStyle={{
                                    backgroundColor: 'var(--color-surface)',
                                    borderColor: 'var(--color-border)',
                                    borderRadius: 10,
                                    fontSize: 12,
                                }}
                                formatter={(value) => {
                                    const num = typeof value === 'number' ? value : Number(value ?? 0);
                                    return mode === 'bandwidth' ? formatBytes(num) : formatCount(num);
                                }}
                            />
                            {mode === 'bandwidth' && (
                                <>
                                    <Area
                                        type="monotone"
                                        dataKey="bytesOut"
                                        name="Download (Out)"
                                        stroke="#22c55e"
                                        strokeWidth={2}
                                        fill="url(#fvrGreen)"
                                    />
                                    <Area
                                        type="monotone"
                                        dataKey="bytesIn"
                                        name="Upload (In)"
                                        stroke="#6366f1"
                                        strokeWidth={2}
                                        fill="url(#fvrIndigo)"
                                    />
                                </>
                            )}
                            {mode === 'requests' && (
                                <Area
                                    type="monotone"
                                    dataKey="requests"
                                    name="Requests"
                                    stroke="#e56a4a"
                                    strokeWidth={2}
                                    fill="url(#fvrCoral)"
                                />
                            )}
                            {mode === 'status' && (
                                <>
                                    <Area
                                        type="monotone"
                                        dataKey="allowed"
                                        name="Allowed"
                                        stroke="#22c55e"
                                        strokeWidth={2}
                                        fill="url(#fvrGreen)"
                                    />
                                    <Area
                                        type="monotone"
                                        dataKey="denied"
                                        name="Denied"
                                        stroke="#ef4444"
                                        strokeWidth={2}
                                        fill="url(#fvrRed)"
                                    />
                                </>
                            )}
                        </AreaChart>
                    </ResponsiveContainer>
                </div>
            )}
        </div>
    );
}
