import { ArrowDown, ArrowUp, Search } from 'lucide-react';
import { useMemo, useState } from 'react';
import type { HostUsageRow, KeyUsageRow } from '../types';
import { formatBytes, formatCount, formatTimeAgo } from '../utils/format';

type ViewMode = 'key' | 'host';
type SortField = 'requests' | 'allowed' | 'denied' | 'bytesIn' | 'bytesOut' | 'totalBytes' | 'lastUsed';

function SortIcon({ active, desc }: { active: boolean; desc: boolean }) {
    if (!active) return null;
    return desc ? <ArrowDown className="ml-1 inline size-3" /> : <ArrowUp className="ml-1 inline size-3" />;
}

interface UsageBreakdownTableProps {
    byKey: KeyUsageRow[];
    byHost: HostUsageRow[];
}

export function UsageBreakdownTable({ byKey, byHost }: UsageBreakdownTableProps) {
    const [view, setView] = useState<ViewMode>('key');
    const [query, setQuery] = useState('');
    const [sortField, setSortField] = useState<SortField>('totalBytes');
    const [sortDesc, setSortDesc] = useState(true);

    const handleSort = (field: SortField) => {
        if (sortField === field) {
            setSortDesc((prev) => !prev);
        } else {
            setSortField(field);
            setSortDesc(true);
        }
    };

    const rows = useMemo(() => {
        const needle = query.trim().toLowerCase();
        const base =
            view === 'key'
                ? byKey.map((r) => ({ ...r, label: r.keyName }))
                : byHost.map((r) => ({ ...r, label: r.host }));
        const filtered = needle ? base.filter((r) => r.label.toLowerCase().includes(needle)) : base;
        return [...filtered].sort((a, b) => {
            const va = a[sortField];
            const vb = b[sortField];
            let cmp = 0;
            if (typeof va === 'number' && typeof vb === 'number') {
                cmp = va - vb;
            } else {
                cmp = String(va).localeCompare(String(vb));
            }
            return sortDesc ? -cmp : cmp;
        });
    }, [byKey, byHost, view, query, sortField, sortDesc]);

    return (
        <div className="flex min-w-0 flex-col gap-3 rounded-[14px] border border-border-subtle bg-surface p-4">
            <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
                <div className="flex items-center gap-1 rounded-lg border border-border bg-bg-alt p-1">
                    <button
                        type="button"
                        onClick={() => setView('key')}
                        className={`rounded-md px-3 py-1 text-xs font-medium transition-colors ${
                            view === 'key'
                                ? 'bg-primary text-white shadow-sm'
                                : 'text-text-muted hover:bg-surface-2 hover:text-text-main'
                        }`}
                    >
                        Usage by API Key
                    </button>
                    <button
                        type="button"
                        onClick={() => setView('host')}
                        className={`rounded-md px-3 py-1 text-xs font-medium transition-colors ${
                            view === 'host'
                                ? 'bg-primary text-white shadow-sm'
                                : 'text-text-muted hover:bg-surface-2 hover:text-text-main'
                        }`}
                    >
                        Usage by Host
                    </button>
                </div>

                <div className="relative w-full sm:w-64">
                    <Search className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-text-muted" />
                    <input
                        type="text"
                        value={query}
                        onChange={(e) => setQuery(e.target.value)}
                        placeholder={view === 'key' ? 'Filter key name...' : 'Filter host...'}
                        className="w-full rounded-lg border border-border bg-bg-alt py-1.5 pr-3 pl-8 text-xs text-text-main placeholder:text-text-muted focus:border-primary focus:outline-none"
                    />
                </div>
            </div>

            <div className="custom-scrollbar overflow-x-auto">
                <table className="w-full border-collapse text-xs">
                    <thead className="border-b border-border-subtle text-text-muted">
                        <tr>
                            <th className="py-2 pr-3 text-left font-semibold">{view === 'key' ? 'API Key' : 'Host'}</th>
                            <th
                                className="cursor-pointer px-2 py-2 text-right font-semibold hover:text-text-main"
                                onClick={() => handleSort('requests')}
                            >
                                Requests
                                <SortIcon active={sortField === 'requests'} desc={sortDesc} />
                            </th>
                            <th
                                className="cursor-pointer px-2 py-2 text-right font-semibold hover:text-text-main"
                                onClick={() => handleSort('allowed')}
                            >
                                Allowed
                                <SortIcon active={sortField === 'allowed'} desc={sortDesc} />
                            </th>
                            <th
                                className="cursor-pointer px-2 py-2 text-right font-semibold hover:text-text-main"
                                onClick={() => handleSort('denied')}
                            >
                                Denied
                                <SortIcon active={sortField === 'denied'} desc={sortDesc} />
                            </th>
                            <th
                                className="cursor-pointer px-2 py-2 text-right font-semibold hover:text-text-main"
                                onClick={() => handleSort('bytesIn')}
                            >
                                Upload
                                <SortIcon active={sortField === 'bytesIn'} desc={sortDesc} />
                            </th>
                            <th
                                className="cursor-pointer px-2 py-2 text-right font-semibold hover:text-text-main"
                                onClick={() => handleSort('bytesOut')}
                            >
                                Download
                                <SortIcon active={sortField === 'bytesOut'} desc={sortDesc} />
                            </th>
                            <th
                                className="cursor-pointer px-2 py-2 text-right font-semibold hover:text-text-main"
                                onClick={() => handleSort('totalBytes')}
                            >
                                Total
                                <SortIcon active={sortField === 'totalBytes'} desc={sortDesc} />
                            </th>
                            <th
                                className="cursor-pointer py-2 pl-2 text-right font-semibold hover:text-text-main"
                                onClick={() => handleSort('lastUsed')}
                            >
                                Last Used
                                <SortIcon active={sortField === 'lastUsed'} desc={sortDesc} />
                            </th>
                        </tr>
                    </thead>
                    <tbody className="divide-y divide-border-subtle/50 font-mono">
                        {rows.length === 0 ? (
                            <tr>
                                <td colSpan={8} className="py-8 text-center font-sans text-text-muted">
                                    No matching records.
                                </td>
                            </tr>
                        ) : (
                            rows.map((row) => (
                                <tr key={row.label} className="transition-colors hover:bg-surface-2/40">
                                    <td className="max-w-[240px] truncate py-2 pr-3 font-medium text-text-main">
                                        {row.label}
                                    </td>
                                    <td className="px-2 py-2 text-right">{formatCount(row.requests)}</td>
                                    <td className="px-2 py-2 text-right text-success">{formatCount(row.allowed)}</td>
                                    <td className="px-2 py-2 text-right text-danger">{formatCount(row.denied)}</td>
                                    <td className="px-2 py-2 text-right">{formatBytes(row.bytesIn)}</td>
                                    <td className="px-2 py-2 text-right text-success">{formatBytes(row.bytesOut)}</td>
                                    <td className="px-2 py-2 text-right font-semibold text-text-main">
                                        {formatBytes(row.totalBytes)}
                                    </td>
                                    <td className="whitespace-nowrap py-2 pl-2 text-right text-text-muted">
                                        {formatTimeAgo(row.lastUsed)}
                                    </td>
                                </tr>
                            ))
                        )}
                    </tbody>
                </table>
            </div>
        </div>
    );
}
