import React from 'react';

export const Intro: React.FC = () => {
  return (
    <section className="pt-10 pb-8 space-y-4">
      {/* Eyebrow badge */}
      <div>
        <span className="inline-block border border-line-strong rounded-[4px] px-2.5 py-1 telemetry text-text-2">
          Repository control
        </span>
      </div>

      {/* Headline with mask reveal */}
      <h1 className="text-[clamp(2.5rem,5vw,4.5rem)] font-bold tracking-[-0.04em] leading-none text-text">
        <span className="block overflow-hidden">
          <span className="block reveal-line">Point AegisCI at a repository.</span>
        </span>
      </h1>

      {/* Subtitle */}
      <p className="text-[16px] font-normal leading-[1.55] text-text-2 max-w-2xl">
        Validate a branch, start a remediation run, or watch it for the next push.
      </p>
    </section>
  );
};

