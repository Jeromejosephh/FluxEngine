"use client";

import { useState } from "react";
import { cn } from "@/src/utils";

const DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

export function SchedulePicker() {
  const [days, setDays] = useState(["Mon", "Tue", "Wed", "Thu", "Fri"]);

  function toggle(day: string) {
    setDays(days.includes(day) ? days.filter((d) => d !== day) : [...days, day]);
  }

  return (
    <div role="group" aria-label="Days to run at 9 AM" className="grid grid-cols-7 gap-1.5 sm:gap-2.5">
      {DAYS.map((day) => {
        const on = days.includes(day);
        return (
          <button
            key={day}
            type="button"
            aria-pressed={on}
            onClick={() => toggle(day)}
            className={cn(
              "flex h-44 min-w-0 flex-col items-center justify-between rounded-lg border py-4 text-sm transition-colors duration-200 sm:h-56 sm:text-base",
              on
                ? "border-[#007acc] bg-[#007acc] font-medium text-white"
                : "border-[#3e3e42] bg-[#252526] text-[#a6a6a6] hover:bg-[#37373d]"
            )}
          >
            {day}
            <span className={cn("text-xs transition-opacity duration-200 sm:text-sm", !on && "opacity-0")}>9 AM</span>
          </button>
        );
      })}
    </div>
  );
}
