import { TestBed } from '@angular/core/testing';
import { of } from 'rxjs';
import { AdminApiService } from '../../services/admin-api.service';
import { UserRefComponent } from './user-ref.component';

describe('Referencia de usuario', () => {
  it('muestra el nombre con el UUID como tooltip y pide cada id una sola vez', async () => {
    const userNames = vi.fn(() => of({ 'u-1': 'ana' }));
    TestBed.configureTestingModule({
      providers: [{ provide: AdminApiService, useValue: { userNames } }],
    });
    const make = (id: string | null) => {
      const f = TestBed.createComponent(UserRefComponent);
      f.componentRef.setInput('id', id);
      f.detectChanges();
      return f;
    };
    const a = make('u-1');
    const b = make('u-1');
    const c = make('u-2');
    const none = make(null);
    expect((a.nativeElement as HTMLElement).textContent).toBe('u-1');
    await Promise.resolve();
    a.detectChanges();
    c.detectChanges();
    expect((a.nativeElement as HTMLElement).textContent).toBe('ana');
    expect((a.nativeElement as HTMLElement).querySelector('span')?.title).toBe('u-1');
    b.detectChanges();
    expect((b.nativeElement as HTMLElement).textContent).toBe('ana');
    expect((c.nativeElement as HTMLElement).textContent).toBe('u-2');
    expect((none.nativeElement as HTMLElement).textContent).toBe('—');
    expect(userNames).toHaveBeenCalledTimes(1);
    expect(userNames).toHaveBeenCalledWith(['u-1', 'u-2']);
  });
});
