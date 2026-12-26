function extent(values: number[]): { min: number; max: number } {
    let min = Infinity;
    let max = -Infinity;
    for (const v of values) {
        if (!Number.isFinite(v)) continue;
        if (v < min) min = v;
        if (v > max) max = v;
    }
    if (min === Infinity) return { min: 0, max: 0 };
    return { min, max };
}

function normalize(value: number, min: number, max: number): number {
    if (max === min) return 0.5;
    return (value - min) / (max - min);
}

interface SparklineProps {
    values?: number[];
    height?: number;
    stroke?: string;
    fill?: boolean;
}

export function Sparkline({ values = [], height = 24, stroke = 'var(--color-primary)', fill = true }: SparklineProps) {
    const clean = values.map((v) => (Number.isFinite(v) ? v : 0));
    if (clean.length < 2) return null;

    const { min, max } = extent(clean);
    const points = clean.map((v, i) => {
        const x = (i / (clean.length - 1)) * 100;
        const y = height - 3 - normalize(v, min, max) * (height - 6);
        return [x, y] as const;
    });

    const line = points.map(([x, y], i) => `${i === 0 ? 'M' : 'L'}${x.toFixed(2)} ${y.toFixed(2)}`).join(' ');
    const area = `${line} L100 ${height} L0 ${height} Z`;

    return (
        <svg
            viewBox={`0 0 100 ${height}`}
            preserveAspectRatio="none"
            className="w-full"
            style={{ height }}
            aria-hidden="true"
        >
            {fill && <path d={area} fill={stroke} fillOpacity="0.12" stroke="none" />}
            <path d={line} fill="none" stroke={stroke} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
    );
}

const HEAT_STEPS = [1, 2, 3];

function cellColor(value: number, max: number): string {
    if (!value) return 'transparent';
    const ratio = max > 0 ? value / max : 0;
    const step = ratio >= 0.67 ? 3 : ratio >= 0.34 ? 2 : 1;
    const pct = (HEAT_STEPS[Math.min(step, HEAT_STEPS.length) - 1] + 1) * 25;
    return `color-mix(in oklab, var(--color-primary) ${pct}%, transparent)`;
}

interface ActivityHeatmapProps {
    grid: number[][];
    max: number;
    cell?: number;
    gap?: number;
}

const DAY_NAMES = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];

export function ActivityHeatmap({ grid, max, cell = 14, gap = 3 }: ActivityHeatmapProps) {
    if (!grid.length) return null;

    return (
        <div className="flex min-w-0 flex-col gap-2 overflow-x-auto pb-1">
            <div className="flex min-w-0 flex-col gap-[3px]" role="img" aria-label="Requests per weekday and hour">
                {grid.map((row, di) => (
                    <div key={DAY_NAMES[di]} className="flex items-center gap-2">
                        <span className="w-7 shrink-0 text-right text-[10px] leading-none text-text-muted">
                            {DAY_NAMES[di]}
                        </span>
                        <div className="flex gap-[3px]">
                            {row.map((v, hi) => (
                                <div
                                    key={hi}
                                    title={`${DAY_NAMES[di]} ${String(hi).padStart(2, '0')}:00 — ${v} request${v === 1 ? '' : 's'}`}
                                    className="rounded-[2px] border border-border"
                                    style={{ width: cell, height: cell, backgroundColor: cellColor(v, max) }}
                                />
                            ))}
                        </div>
                    </div>
                ))}
                <div className="flex items-center gap-2">
                    <span className="w-7 shrink-0" />
                    <div className="flex" style={{ width: 24 * cell + 23 * gap }}>
                        {Array.from({ length: 24 }, (_, hi) => (
                            <span
                                key={hi}
                                className="text-[9px] text-text-muted"
                                style={{ width: cell + gap, textAlign: hi % 6 === 0 ? 'left' : 'center' }}
                            >
                                {hi % 6 === 0 ? String(hi).padStart(2, '0') : ''}
                            </span>
                        ))}
                    </div>
                </div>
            </div>
            <div className="flex items-center gap-1 text-[10px] text-text-muted">
                <span>less</span>
                {[0, 1, 2, 3].map((s) => (
                    <span
                        key={s}
                        className="rounded-[2px] border border-border"
                        style={{ width: 9, height: 9, backgroundColor: cellColor(s === 0 ? 0 : s + 1, 4) }}
                    />
                ))}
                <span>more</span>
            </div>
        </div>
    );
}
