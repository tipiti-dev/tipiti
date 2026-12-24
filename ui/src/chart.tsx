// Stacked columns of allowed and blocked queries over time, with a tooltip and
// a table for people who cannot or prefer not to read the chart.
import { useState } from 'preact/hooks';
import type { Bucket } from './api.gen.ts';
import { compact, number, percent } from './format.ts';
import { useWidth } from './ui.tsx';

const HEIGHT = 180;
const LEFT = 44;
const BOTTOM = 22;
const TOP = 8;

/** Round steps that cover `max` with about three lines. */
export function ticks(max: number): number[] {
  const rough = Math.max(1, max) / 3;
  const power = 10 ** Math.floor(Math.log10(rough));
  const step = Math.max(1, ([1, 2, 5, 10].find((n) => n * power >= rough) ?? 10) * power);
  return Array.from({ length: Math.ceil(Math.max(1, max) / step) + 1 }, (_, n) => n * step);
}

/** A column with rounded top corners, square at its base. */
function column(x: number, y: number, width: number, height: number, rounded: boolean) {
  const r = rounded ? Math.min(3, width / 2, height) : 0;
  return `M${x},${y + height}V${y + r}q0,${-r} ${r},${-r}h${width - 2 * r}q${r},0 ${r},${r}V${y + height}z`;
}

export function QueryChart(props: { buckets: Bucket[]; bucketSeconds: number }) {
  const [ref, width] = useWidth<HTMLDivElement>();
  const [active, setActive] = useState<number | null>(null);
  const { buckets } = props;
  const lines = ticks(Math.max(...buckets.map((b) => b.queries), 0));
  const top = lines.at(-1) ?? 1;
  const plot = HEIGHT - TOP - BOTTOM;
  const slot = Math.max(0, width - LEFT) / Math.max(1, buckets.length);
  const bar = Math.max(1, Math.min(24, slot - 2));
  const y = (value: number) => TOP + plot * (1 - value / top);
  const time = (unix: number) =>
    new Date(unix * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false });
  const labelEvery = Math.max(1, Math.ceil(buckets.length / Math.max(2, Math.floor(width / 110))));
  const shown = active === null ? undefined : buckets[active];

  const pick = (event: PointerEvent & { currentTarget: SVGSVGElement }) => {
    const x = event.clientX - event.currentTarget.getBoundingClientRect().left - LEFT;
    const index = Math.floor(x / slot);
    setActive(index >= 0 && index < buckets.length ? index : null);
  };
  return (
    <div class="chart" ref={ref}>
      <div class="legend">
        <span>
          <i class="allowed" /> Allowed
        </span>
        <span>
          <i class="blocked" /> Blocked
        </span>
      </div>
      {width > 0 && (
        <svg
          width={width}
          height={HEIGHT}
          role="img"
          aria-label="Queries over time, allowed and blocked. The table below has the same numbers."
          onPointerMove={pick}
          onPointerLeave={() => setActive(null)}
        >
          {lines.map((value) => (
            <g key={value}>
              <line class="grid" x1={LEFT} x2={width} y1={y(value)} y2={y(value)} />
              <text class="axis" x={LEFT - 8} y={y(value) + 4} text-anchor="end">
                {compact(value)}
              </text>
            </g>
          ))}
          {active !== null && (
            <rect class="cursor" x={LEFT + active * slot} y={TOP} width={slot} height={plot} />
          )}
          {buckets.map((bucket, index) => {
            const x = LEFT + index * slot + (slot - bar) / 2;
            const allowed = bucket.queries - bucket.blocked;
            const allowedHeight = (allowed / top) * plot;
            const blockedHeight = (bucket.blocked / top) * plot;
            // A gap in the surface color separates the two parts.
            const gap = allowed > 0 && blockedHeight > 3 ? 2 : 0;
            const base = y(allowed);
            return (
              <g key={bucket.start}>
                {allowed > 0 && (
                  <path class="allowed" d={column(x, base, bar, allowedHeight, bucket.blocked === 0)} />
                )}
                {bucket.blocked > 0 && (
                  <path class="blocked" d={column(x, base - blockedHeight, bar, blockedHeight - gap, true)} />
                )}
                {index % labelEvery === 0 && index * slot < width - LEFT - 30 && (
                  <text class="axis" x={x} y={HEIGHT - 5}>
                    {time(bucket.start)}
                  </text>
                )}
              </g>
            );
          })}
        </svg>
      )}
      {shown && active !== null && (
        <div
          class={`tooltip${LEFT + active * slot > width / 2 ? ' left' : ''}`}
          style={{ left: `${LEFT + (active + 0.5) * slot}px` }}
        >
          <strong>
            {time(shown.start)}–{time(shown.start + props.bucketSeconds)}
          </strong>
          <span>
            <i class="allowed" /> {number(shown.queries - shown.blocked)} allowed
          </span>
          <span>
            <i class="blocked" /> {number(shown.blocked)} blocked ({percent(shown.blocked, shown.queries)})
          </span>
        </div>
      )}
      <details>
        <summary>Show as table</summary>
        <div class="scroll">
          <table>
            <thead>
              <tr>
                <th>From</th>
                <th class="num">Allowed</th>
                <th class="num">Blocked</th>
                <th class="num">From cache</th>
              </tr>
            </thead>
            <tbody>
              {buckets.map((bucket) => (
                <tr key={bucket.start}>
                  <td>{time(bucket.start)}</td>
                  <td class="num">{number(bucket.queries - bucket.blocked)}</td>
                  <td class="num">{number(bucket.blocked)}</td>
                  <td class="num">{number(bucket.cached)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
    </div>
  );
}
