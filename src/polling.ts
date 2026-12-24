// One controller per worker loop. A local write wakes an idle scan worker;
// the SQL outbox remains authoritative when a notification is lost.
export class PollBackoff {
  private delay = 500;
  private pendingWake = false;
  private interrupt: (() => void) | null = null;

  get delayMs() {
    return this.delay;
  }

  reset() {
    this.delay = 500;
  }

  wake() {
    this.reset();
    if (this.interrupt) this.interrupt();
    else this.pendingWake = true;
  }

  wait(foundWork: boolean): Promise<void> {
    if (this.pendingWake) {
      this.pendingWake = false;
      this.reset();
      return Promise.resolve();
    }
    this.delay = foundWork ? 500 : Math.min(5000, this.delay + 500);
    return new Promise((resolve) => {
      const finish = () => {
        this.interrupt = null;
        resolve();
      };
      const timer = setTimeout(finish, this.delay);
      this.interrupt = () => {
        clearTimeout(timer);
        finish();
      };
    });
  }
}
