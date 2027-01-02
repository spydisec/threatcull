// SPDX-License-Identifier: AGPL-3.0-only
// Dashboard trend charts. The server embeds the numbers as JSON in #chart-data and marks
// each canvas with data-chart="<period>-<kind>"; this draws them with Chart.js (bundled,
// never from a CDN). htmx swaps a fresh dashboard in every minute, so charts are redrawn
// after each swap, without animation after the first draw.
import {
  CategoryScale,
  Chart,
  type ChartConfiguration,
  Filler,
  LinearScale,
  LineController,
  LineElement,
  PointElement,
  Tooltip,
} from "chart.js";

Chart.register(CategoryScale, Filler, LinearScale, LineController, LineElement, PointElement, Tooltip);

interface Series {
  labels: string[];
  ip: (number | null)[];
  domain: (number | null)[];
}

type Period = "day" | "month";
type Kind = "ip" | "domain";
type ChartData = Record<Period, Series>;

const KIND_TOKENS: Record<Kind, string> = { ip: "--flow-ip", domain: "--flow-domain" };

let firstDraw = true;
let chosen: string | null = null; // the period picked here, kept across the minute's refresh

function token(name: string): string {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}

function translucent(color: string, alpha: number): string {
  return `color-mix(in srgb, ${color} ${Math.round(alpha * 100)}%, transparent)`;
}

const num = (value: number | null | undefined): string => (value == null ? "-" : Number(value).toLocaleString());

function applyTheme(): void {
  Chart.defaults.font.family = token("--font");
  Chart.defaults.color = token("--muted");
  Chart.defaults.borderColor = token("--border");
  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  Chart.defaults.animation = reduced || !firstDraw ? false : { duration: 400 };
}

// Zoom the axis onto its data, so hour-to-hour change shows.
function padded(values: (number | null)[]): { suggestedMin?: number; suggestedMax?: number } {
  const known = values.filter((v): v is number => v != null);
  if (!known.length) return {};
  const low = Math.min(...known);
  const high = Math.max(...known);
  const pad = Math.max(2, Math.round((high - low) * 0.1));
  return { suggestedMin: Math.max(0, low - pad), suggestedMax: high + pad };
}

function trendChart(series: Series, kind: Kind): ChartConfiguration<"line"> {
  const color = token(KIND_TOKENS[kind]);
  return {
    type: "line",
    data: {
      labels: series.labels,
      datasets: [
        {
          data: series[kind],
          borderColor: color,
          backgroundColor: translucent(color, 0.1),
          borderWidth: 2,
          fill: true,
          tension: 0.2,
          // Points until they read as a line; an older Compile may have no number.
          pointRadius: series[kind].filter((value) => value !== null).length < 3 ? 3.5 : 0,
          pointHitRadius: 12,
          pointBackgroundColor: color,
          spanGaps: true,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      interaction: { mode: "index", intersect: false },
      plugins: { tooltip: { displayColors: false, callbacks: { label: (ctx) => num(ctx.raw as number | null) } } },
      scales: {
        x: { grid: { display: false }, ticks: { maxTicksLimit: 4, maxRotation: 0, autoSkipPadding: 16 } },
        y: { ...padded(series[kind]), ticks: { maxTicksLimit: 4, precision: 0 } },
      },
    },
  };
}

// Show the chosen period. A hidden canvas has no size, so draw only what is visible.
function drawAll(): void {
  const source = document.getElementById("chart-data");
  if (!source?.textContent) return;
  const data = JSON.parse(source.textContent) as ChartData;
  const wanted = chosen ? document.querySelector<HTMLInputElement>(`input[name="trend-period"][value="${chosen}"]`) : null;
  if (wanted) wanted.checked = true;
  const period = document.querySelector<HTMLInputElement>('input[name="trend-period"]:checked')?.value;
  for (const panel of document.querySelectorAll<HTMLElement>("[data-period]")) {
    panel.hidden = panel.dataset.period !== period;
  }
  applyTheme();
  for (const canvas of document.querySelectorAll<HTMLCanvasElement>("canvas[data-chart]")) {
    Chart.getChart(canvas)?.destroy();
    const [of, kind] = (canvas.dataset.chart ?? "").split("-") as [Period, Kind];
    if (of === period) new Chart(canvas, trendChart(data[of], kind) as ChartConfiguration);
  }
  firstDraw = false;
}

export function initCharts(): void {
  drawAll();
  document.addEventListener("htmx:afterSwap", drawAll);
  document.addEventListener("change", (event) => {
    const input = event.target as HTMLInputElement | null;
    if (input?.name !== "trend-period") return;
    chosen = input.value;
    drawAll();
  });
  window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", drawAll);
}
