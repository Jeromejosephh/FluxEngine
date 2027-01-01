//same colours as the steps on the Workflows page
const COLOURS = {
  GET: "bg-[#1e2a3a] text-[#569cd6]",
  IF: "bg-[#2a2a1e] text-[#dcdcaa]",
  THEN: "bg-[#2a1e3a] text-[#c586c0]",
};

export type StepType = keyof typeof COLOURS;

export function StepBadge({ type }: { type: StepType }) {
  return <span className={`rounded px-2 py-0.5 text-xs font-semibold ${COLOURS[type]}`}>{type}</span>;
}
