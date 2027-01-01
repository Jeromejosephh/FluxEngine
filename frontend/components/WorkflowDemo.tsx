"use client";

import { useState } from "react";
import { Play } from "lucide-react";
import { cn } from "@/src/utils";
import { StepBadge } from "@/components/StepBadge";

const ROWS = [
  { company: "Northwind", role: "Backend Engineer", status: "applied", due: "15 Jan" },
  { company: "Tidewater", role: "Data Engineer", status: "interview", due: "16 Jan" },
  { company: "Kea Systems", role: "Full-Stack Engineer", status: "applied", due: "18 Jan" },
  { company: "Fernhill", role: "Platform Engineer", status: "offer", due: "19 Jan" },
  { company: "Harbour Labs", role: "Python Developer", status: "applied", due: "22 Jan" },
];
const STATUSES = ["applied", "interview", "offer"];

const PANEL = "flex min-w-0 flex-col rounded-lg border border-[#3e3e42] bg-[#252526] p-4";

//when each part of a run plays, in milliseconds
const FILTER_AT = 900;
const SEND_AT = 1900;

function after(ms: number) {
  return { animationDelay: `${ms}ms` };
}

function Title({ type, children }: { type: "GET" | "IF" | "THEN"; children: string }) {
  return (
    <h3 className="mb-4 flex items-center gap-2.5 font-medium">
      <StepBadge type={type} />
      {children}
    </h3>
  );
}

function Wire({ at }: { at: number }) {
  return (
    <div aria-hidden="true" className="flux-wire relative mx-auto h-7 w-0.5 bg-[#3e3e42] lg:my-auto lg:h-0.5 lg:w-full">
      <span className="flux-pulse absolute size-2.5 rounded-full bg-[#4ec9b0]" style={after(at)} />
    </div>
  );
}

export function WorkflowDemo() {
  const [status, setStatus] = useState("applied");
  const [run, setRun] = useState(0);
  const matches = ROWS.filter((row) => row.status === status);

  function choose(next: string) {
    setStatus(next);
    setRun(run + 1);
  }

  return (
    <section aria-label="Try an example workflow">
      <div className="mb-4 flex items-center justify-between gap-4">
        <div className="sm:flex sm:items-center sm:gap-4">
          <h2 className="text-lg font-semibold">Follow-up Checker</h2>
          <p className="flex items-center gap-2 text-sm text-[#a6a6a6]">
            <span aria-hidden="true" className="size-1.5 rounded-full bg-[#4ec9b0]" />
            9 AM, every day
          </p>
        </div>
        <button
          type="button"
          onClick={() => setRun(run + 1)}
          className="inline-flex min-h-11 items-center gap-2 rounded border border-[#2f6b53] bg-[#1e3a2f] px-4 text-sm font-medium text-[#4ec9b0] transition-colors hover:bg-[#25493b]"
        >
          <Play aria-hidden="true" className="size-3.5 fill-current" />
          Run
        </button>
      </div>

      {/* a new key starts the animations again */}
      <div key={run} className="grid lg:grid-cols-[1.25fr_2.5rem_0.9fr_2.5rem_1.25fr]">
        <div className={PANEL}>
          <Title type="GET">Job applications</Title>
          <table className="w-full flex-1 text-left text-sm">
            <thead className="sr-only">
              <tr>
                <th>Company</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {ROWS.map((row, i) => {
                const kept = row.status === status;
                return (
                  <tr
                    key={row.company}
                    className={cn("border-t border-[#333337]", kept ? "flux-kept" : "flux-dropped text-[#8f8f8f]")}
                    style={after(FILTER_AT + i * 70)}
                  >
                    <td className="py-2 pr-3">{row.company}</td>
                    <td className={cn("py-2 text-right", kept && "text-[#dcdcaa]")}>{row.status}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        <Wire at={300} />

        <div className={PANEL}>
          <Title type="IF">Status is</Title>
          <div role="group" aria-label="Status to look for" className="flex flex-wrap gap-2 lg:flex-col">
            {STATUSES.map((option) => (
              <button
                key={option}
                type="button"
                aria-pressed={option === status}
                onClick={() => choose(option)}
                className={cn(
                  "min-h-11 rounded border px-3.5 text-left text-sm transition-colors lg:min-h-10",
                  option === status
                    ? "border-[#8a8a5c] bg-[#2a2a1e] text-[#dcdcaa]"
                    : "border-[#3e3e42] text-[#a6a6a6] hover:bg-[#37373d] hover:text-[#d4d4d4]"
                )}
              >
                {option}
              </button>
            ))}
          </div>
          <p role="status" className="mt-auto pt-4 text-sm text-[#a6a6a6]">
            {matches.length} of {ROWS.length} rows match
          </p>
        </div>

        <Wire at={1400} />

        <div className={PANEL}>
          <Title type="THEN">Send an email</Title>
          <div className="flux-send flex min-h-48 flex-1 flex-col rounded bg-[#1e1e1e] p-4 text-sm lg:min-h-0" style={after(SEND_AT)}>
            <p className="text-[#a6a6a6]">To you@example.com</p>
            <p className="mt-0.5 font-medium text-white">Follow-up reminder</p>
            <ul className="mt-3 space-y-2 border-t border-[#3e3e42] pt-3">
              {matches.map((row, i) => (
                <li key={row.company} className="flux-send" style={after(SEND_AT + 150 + i * 110)}>
                  {row.company}, {row.role}
                  <span className="block text-[#a6a6a6]">Follow up by {row.due}</span>
                </li>
              ))}
            </ul>
          </div>
        </div>
      </div>
    </section>
  );
}
