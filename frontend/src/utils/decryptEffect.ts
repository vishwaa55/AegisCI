/**
 * Runs a 220ms text decrypt stepping effect every 25ms.
 * Resolves immediately if prefers-reduced-motion is active.
 */
export function runDecryptEffect(
  finalText: string,
  onUpdate: (currentText: string) => void,
  onComplete?: () => void
): () => void {
  // Check reduced motion preference
  const prefersReduced =
    typeof window !== 'undefined' &&
    window.matchMedia &&
    window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  if (prefersReduced) {
    onUpdate(finalText);
    if (onComplete) onComplete();
    return () => {};
  }

  const chars = '0123456789ABCDEF!@#$%&*';
  const duration = 220;
  const stepInterval = 25;
  const totalSteps = Math.floor(duration / stepInterval);
  let step = 0;

  const interval = setInterval(() => {
    step++;
    const progress = step / totalSteps;
    const revealedLength = Math.floor(progress * finalText.length);

    let scrambled = '';
    for (let i = 0; i < finalText.length; i++) {
      if (i < revealedLength || finalText[i] === ' ') {
        scrambled += finalText[i];
      } else {
        scrambled += chars[Math.floor(Math.random() * chars.length)];
      }
    }

    onUpdate(scrambled);

    if (step >= totalSteps) {
      clearInterval(interval);
      onUpdate(finalText);
      if (onComplete) onComplete();
    }
  }, stepInterval);

  return () => clearInterval(interval);
}
