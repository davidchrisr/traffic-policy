// An explicit refresh survives a cancelled or failed batch. A view load only needs its own index.
export class RequestIndexRefresh {
  private pending = false;

  request(explicit: boolean, changingView = false): boolean {
    if (explicit) this.pending = true;

    return this.pending || changingView;
  }

  installed(): void {
    this.pending = false;
  }
}
