import type { Metadata } from "next";
import Image from "next/image";
import Link from "next/link";
import { DemoButton } from "@/components/DemoButton";
import workflow from "@/public/workflow.png";

const PITCH = "Build multi-step data workflows and run them on a schedule.";

export const metadata: Metadata = {
  title: "FluxEngine | Workflow automation",
  description: PITCH,
};

const FEATURES = [
  { title: "Chain steps", text: "Each step works on the results of the one before it." },
  { title: "Run it your way", text: "Start a workflow yourself, or set the days and time." },
  { title: "Storage built in", text: "Your tables live in FluxEngine. No separate database to set up." },
];

export default function Home() {
  return (
    <div className="flex h-full flex-col overflow-y-auto">
      <header className="mx-auto flex w-full max-w-6xl items-center justify-between px-6 py-3">
        <span className="font-semibold tracking-wide">FluxEngine</span>
        <Link
          href="/login"
          className="inline-flex min-h-11 items-center text-sm text-[#a6a6a6] hover:text-[#d4d4d4]"
        >
          Sign in
        </Link>
      </header>

      <main className="mx-auto my-auto w-full max-w-6xl px-6 pb-8">
        <div className="grid items-center gap-8 lg:grid-cols-[2fr_3fr] lg:gap-12">
          <div>
            <h1 className="text-3xl font-semibold text-balance text-white lg:text-4xl">{PITCH}</h1>
            <div className="mt-6 flex flex-wrap gap-3">
              <DemoButton />
              <a
                href="https://github.com/Jeromejosephh/FluxEngine"
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex min-h-11 items-center justify-center rounded border border-[#3e3e42] px-5 text-sm font-medium transition-colors hover:bg-[#37373d]"
              >
                View on GitHub
              </a>
            </div>
          </div>
          <Image
            src={workflow}
            alt="A workflow in FluxEngine that gets job applications, keeps the ones still waiting, then emails a reminder every day at 9 AM"
            preload
            sizes="(min-width: 1024px) 640px, 100vw"
            className="h-auto w-full rounded-lg border border-[#3e3e42]"
          />
        </div>

        <ul className="mt-8 grid gap-5 sm:grid-cols-3 lg:mt-12">
          {FEATURES.map(({ title, text }) => (
            <li key={title} className="border-t border-[#3e3e42] pt-4">
              <h2 className="text-sm font-semibold">{title}</h2>
              <p className="mt-1 text-sm text-[#a6a6a6]">{text}</p>
            </li>
          ))}
        </ul>
      </main>
    </div>
  );
}
