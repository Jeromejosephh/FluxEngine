import type { Metadata } from "next";
import Link from "next/link";
import { DemoButton } from "@/components/DemoButton";
import { SchedulePicker } from "@/components/SchedulePicker";
import { StepBadge, type StepType } from "@/components/StepBadge";
import { WorkflowDemo } from "@/components/WorkflowDemo";

const TITLE = "FluxEngine | Workflow automation";
const DESCRIPTION = "Build multi-step data workflows and run them on a schedule.";

export const metadata: Metadata = {
  metadataBase: new URL("https://flux-engine.vercel.app"),
  title: TITLE,
  description: DESCRIPTION,
  openGraph: { title: TITLE, description: DESCRIPTION, url: "/", siteName: "FluxEngine", type: "website" },
  twitter: { card: "summary_large_image" },
};

const INPUTS = ["CSV file", "Shared form", "Webhook"];
const OUTPUTS = ["Email", "Slack or ntfy", "Webhook"];

const TEMPLATES: { name: string; text: string; steps: [StepType, string][] }[] = [
  {
    name: "Job Tracker",
    text: "Track job applications and get email reminders for follow-ups.",
    steps: [["GET", "Applications"], ["IF", "Applied"], ["THEN", "Email"]],
  },
  {
    name: "Expense Tracker",
    text: "Log expenses and get weekly email summaries.",
    steps: [["GET", "Expenses"], ["THEN", "Email"]],
  },
  {
    name: "Contact Follow-up",
    text: "Keep track of people you need to follow up with.",
    steps: [["GET", "Contacts"], ["IF", "Pending"], ["THEN", "Email"]],
  },
];

const STACK = [
  { name: "FastAPI", text: "Runs the API and every workflow step." },
  { name: "DuckDB", text: "Stores the data inside the app, so there’s no database server to set up." },
  { name: "APScheduler", text: "Starts each workflow at its set time." },
  { name: "JWT sign-in", text: "Handles accounts, with roles for admins and editors." },
  { name: "Next.js", text: "The interface you see here." },
  { name: "Pytest", text: "More than 200 tests cover the backend." },
];

const WRAP = "mx-auto w-full max-w-6xl px-5 sm:px-8";
const HEADING = "text-3xl font-semibold tracking-tight text-balance text-white md:text-5xl";
const LEAD = "mt-4 max-w-md text-lg text-pretty text-[#a6a6a6]";

function Ends({ items, side }: { items: string[]; side: "in" | "out" }) {
  return (
    <ul aria-label={side === "in" ? "Ways in" : "Ways out"} className="flex min-w-0 flex-col gap-4">
      {items.map((item) => (
        <li
          key={item}
          className="flex h-16 items-center justify-center rounded-lg border border-[#3e3e42] bg-[#252526] px-2 text-center text-sm font-medium sm:text-base"
        >
          {item}
        </li>
      ))}
    </ul>
  );
}

//three lines that meet in the middle, lined up with the boxes beside them
function Lines({ flip, colour }: { flip?: boolean; colour: string }) {
  return (
    <svg
      aria-hidden="true"
      viewBox="0 0 100 224"
      preserveAspectRatio="none"
      className={`h-56 w-full ${flip ? "-scale-x-100" : ""}`}
      fill="none"
      stroke={colour}
      strokeWidth="2"
    >
      {[32, 112, 192].map((y, i) => {
        const d = `M0 ${y} C60 ${y} 40 112 100 112`;
        return (
          <g key={y}>
            <path d={d} vectorEffect="non-scaling-stroke" opacity="0.45" />
            <path
              d={d}
              vectorEffect="non-scaling-stroke"
              strokeLinecap="round"
              className={`flux-stream ${flip ? "flux-stream-out" : ""}`}
              style={{ animationDelay: `${i * 0.7}s` }}
            />
          </g>
        );
      })}
    </svg>
  );
}

export default function Home() {
  return (
    <div className="h-full overflow-y-auto">
      <header className={`${WRAP} flex h-16 items-center justify-between`}>
        <span className="text-lg font-semibold tracking-tight text-white">FluxEngine</span>
        <Link href="/login" className="inline-flex min-h-11 items-center text-[#a6a6a6] transition-colors hover:text-white">
          Sign in
        </Link>
      </header>

      <main>
        <div className={`${WRAP} pt-8 pb-20 md:pb-28`}>
          <h1 className="text-[2.75rem] leading-none font-semibold tracking-tighter text-balance text-white sm:text-6xl lg:text-[4.75rem]">
            Workflows that run themselves
          </h1>
          <div className="mt-5 flex flex-col gap-6 lg:mt-7 lg:flex-row lg:items-start lg:justify-between lg:gap-12">
            <p className="max-w-lg text-lg text-pretty text-[#a6a6a6] lg:text-xl">
              Get your data, check it against a rule, then send the result. FluxEngine does it on your schedule.
            </p>
            <div className="flex flex-wrap gap-3 lg:max-w-sm lg:shrink-0 lg:justify-end">
              <DemoButton />
              <a
                href="https://github.com/Jeromejosephh/FluxEngine"
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex min-h-12 items-center justify-center rounded border border-[#3e3e42] px-6 font-medium transition-colors hover:bg-[#37373d]"
              >
                View on GitHub
              </a>
            </div>
          </div>
          <div className="mt-6 lg:mt-2">
            <WorkflowDemo />
          </div>
        </div>

        <section aria-labelledby="schedule" className="border-y border-[#3e3e42] bg-[#181818] py-20 md:py-28">
          <div className={`${WRAP} grid items-center gap-10 lg:grid-cols-[2fr_3fr] lg:gap-16`}>
            <div>
              <h2 id="schedule" className={HEADING}>Pick the days and the time</h2>
              <p className={LEAD}>Each run is saved in the logs, so you can see which steps worked.</p>
            </div>
            <div className="flux-rise">
              <SchedulePicker />
            </div>
          </div>
        </section>

        <section aria-labelledby="connect" className={`${WRAP} py-20 md:py-32`}>
          <h2 id="connect" className={HEADING}>Data comes in, messages go out</h2>
          <div className="flux-rise mt-12 grid grid-cols-[minmax(0,1fr)_2.25rem_auto_2.25rem_minmax(0,1fr)] items-center md:mt-16 md:grid-cols-[minmax(0,1fr)_8rem_auto_8rem_minmax(0,1fr)]">
            <Ends items={INPUTS} side="in" />
            <Lines colour="#569cd6" />
            <div className="flex size-16 items-center justify-center rounded-lg bg-[#007acc] text-sm font-semibold text-white sm:size-36 sm:text-xl">
              <span className="sm:hidden">Flux</span>
              <span className="hidden sm:inline">FluxEngine</span>
            </div>
            <Lines flip colour="#c586c0" />
            <Ends items={OUTPUTS} side="out" />
          </div>
        </section>

        <section aria-labelledby="templates" className={`${WRAP} pb-20 md:pb-32`}>
          <h2 id="templates" className={HEADING}>Start from a template</h2>
          <ul className="mt-10 md:mt-14">
            {TEMPLATES.map(({ name, text, steps }) => (
              <li
                key={name}
                className="flux-rise grid gap-4 border-t border-[#3e3e42] py-7 lg:grid-cols-[1fr_1fr] lg:items-center lg:gap-12"
              >
                <div>
                  <h3 className="text-xl font-semibold text-white">{name}</h3>
                  <p className="mt-1 text-pretty text-[#a6a6a6]">{text}</p>
                </div>
                <ol className="flex flex-wrap gap-x-6 gap-y-2 lg:justify-end">
                  {steps.map(([type, label]) => (
                    <li key={type} className="flex items-center gap-2">
                      <StepBadge type={type} />
                      {label}
                    </li>
                  ))}
                </ol>
              </li>
            ))}
          </ul>
        </section>

        <section aria-labelledby="built" className="border-t border-[#3e3e42] bg-[#181818] py-20 md:py-28">
          <div className={WRAP}>
            <h2 id="built" className={HEADING}>How it’s built</h2>
            <dl className="mt-10 grid gap-x-12 gap-y-8 sm:grid-cols-2 md:mt-14 lg:grid-cols-3">
              {STACK.map(({ name, text }) => (
                <div key={name}>
                  <dt className="text-lg font-semibold text-white">{name}</dt>
                  <dd className="mt-1 text-pretty text-[#a6a6a6]">{text}</dd>
                </div>
              ))}
            </dl>
          </div>
        </section>

        <section aria-labelledby="try" className="bg-[#0069ac] py-20 text-white md:py-28">
          <div className={`${WRAP} flex flex-col gap-8 md:flex-row md:items-end md:justify-between`}>
            <div>
              <h2 id="try" className={HEADING}>Build one yourself</h2>
              <p className="mt-4 text-lg">The demo opens in one click. No sign-up needed.</p>
            </div>
            <div className="flex flex-wrap gap-3 md:max-w-xs md:justify-end">
              <DemoButton colour="white" />
            </div>
          </div>
        </section>
      </main>
    </div>
  );
}
