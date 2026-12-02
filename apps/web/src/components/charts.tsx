import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { Severity } from "@/lib/types";

const SEVERITY_COLORS: Record<string, string> = {
  critical: "#f87171",
  high: "#fb923c",
  medium: "#fbbf24",
  low: "#38bdf8",
  info: "#64748b",
};

const tooltipStyle = {
  backgroundColor: "#0b1526",
  border: "1px solid #1e293b",
  borderRadius: 8,
  fontSize: 12,
  color: "#e2e8f0",
};

export function SeverityDonut({ data, height = 220 }: { data: Record<string, number>; height?: number }) {
  const entries = Object.entries(data).filter(([, value]) => value > 0);
  const chartData = entries.length ? entries.map(([name, value]) => ({ name, value })) : [{ name: "none", value: 1 }];
  return (
    <ResponsiveContainer width="100%" height={height}>
      <PieChart>
        <Pie data={chartData} dataKey="value" nameKey="name" innerRadius={55} outerRadius={82} paddingAngle={2} strokeWidth={0}>
          {chartData.map((entry) => (
            <Cell key={entry.name} fill={entries.length ? SEVERITY_COLORS[entry.name] ?? "#64748b" : "#1e293b"} />
          ))}
        </Pie>
        {entries.length ? <Tooltip contentStyle={tooltipStyle} /> : null}
        <Legend
          verticalAlign="bottom"
          iconType="circle"
          iconSize={7}
          formatter={(value: string) => <span style={{ color: "#94a3b8", fontSize: 11 }}>{entries.length ? String(value).toUpperCase() : "No open findings"}</span>}
        />
      </PieChart>
    </ResponsiveContainer>
  );
}

export interface TrendPoint {
  date: string;
  label?: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export function PostureTrend({ data, height = 240 }: { data: TrendPoint[]; height?: number }) {
  if (!data.length) {
    return <div className="flex h-[220px] items-center justify-center text-xs text-muted-foreground">No completed assessments yet — the trend starts with your first scan.</div>;
  }
  return (
    <ResponsiveContainer width="100%" height={height}>
      <AreaChart data={data} margin={{ top: 8, right: 8, left: -20, bottom: 0 }}>
        <defs>
          {Object.entries(SEVERITY_COLORS).map(([key, color]) => (
            <linearGradient key={key} id={`grad-${key}`} x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor={color} stopOpacity={0.5} />
              <stop offset="95%" stopColor={color} stopOpacity={0.03} />
            </linearGradient>
          ))}
        </defs>
        <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" vertical={false} />
        <XAxis dataKey="date" tick={{ fill: "#64748b", fontSize: 10 }} tickLine={false} axisLine={false} />
        <YAxis allowDecimals={false} tick={{ fill: "#64748b", fontSize: 10 }} tickLine={false} axisLine={false} />
        <Tooltip contentStyle={tooltipStyle} />
        <Legend iconType="circle" iconSize={7} wrapperStyle={{ fontSize: 11, color: "#94a3b8" }} />
        {(["critical", "high", "medium", "low"] as const).map((key) => (
          <Area
            key={key}
            type="monotone"
            dataKey={key}
            stackId="1"
            stroke={SEVERITY_COLORS[key]}
            fill={`url(#grad-${key})`}
            strokeWidth={1.5}
            name={key}
          />
        ))}
      </AreaChart>
    </ResponsiveContainer>
  );
}

export function DistributionBars({ data, color = "#38bdf8" }: { data: { name: string; value: number }[]; color?: string }) {
  if (!data.length) return <p className="py-6 text-center text-xs text-muted-foreground">No data in this window.</p>;
  const max = Math.max(...data.map((item) => item.value), 1);
  return (
    <div className="space-y-2.5">
      {data.map((item) => (
        <div key={item.name} className="space-y-1">
          <div className="flex items-center justify-between text-xs">
            <span className="truncate text-muted">{item.name}</span>
            <span className="ml-2 font-mono text-[11px] text-muted-foreground">{item.value}</span>
          </div>
          <div className="h-1.5 overflow-hidden rounded-full bg-raised">
            <div className="h-full rounded-full" style={{ width: `${(item.value / max) * 100}%`, backgroundColor: color }} />
          </div>
        </div>
      ))}
    </div>
  );
}

export function ScannerBars({ data }: { data: { engine: string; completed: number; failed: number; success_rate: number | null }[] }) {
  if (!data.length) return <p className="py-6 text-center text-xs text-muted-foreground">No scan jobs recorded yet.</p>;
  return (
    <ResponsiveContainer width="100%" height={Math.max(160, data.length * 44)}>
      <BarChart data={data} layout="vertical" margin={{ left: 10, right: 20 }}>
        <CartesianGrid stroke="#1e293b" horizontal={false} strokeDasharray="3 3" />
        <XAxis type="number" allowDecimals={false} tick={{ fill: "#64748b", fontSize: 10 }} axisLine={false} tickLine={false} />
        <YAxis type="category" dataKey="engine" width={95} tick={{ fill: "#94a3b8", fontSize: 11 }} axisLine={false} tickLine={false} />
        <Tooltip contentStyle={tooltipStyle} />
        <Bar dataKey="completed" stackId="a" fill="#34d399" name="Completed" radius={[0, 0, 0, 0]} />
        <Bar dataKey="failed" stackId="a" fill="#f87171" name="Failed" radius={[0, 3, 3, 0]} />
      </BarChart>
    </ResponsiveContainer>
  );
}

export const severityColor = (severity: Severity | string) => SEVERITY_COLORS[severity] ?? SEVERITY_COLORS.info;
