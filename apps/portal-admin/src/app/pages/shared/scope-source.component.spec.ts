import { TestBed } from '@angular/core/testing';
import { ScopeSourceComponent } from './scope-source.component';

function chip(here: string, source: string, capped = false): string {
  const fixture = TestBed.createComponent(ScopeSourceComponent);
  fixture.componentRef.setInput('here', here);
  fixture.componentRef.setInput('source', source);
  fixture.componentRef.setInput('capped', capped);
  fixture.detectChanges();
  return (fixture.nativeElement as HTMLElement).textContent?.trim() ?? '';
}

describe('ScopeSourceComponent', () => {
  it('says whether the value is set here, inherited or capped', () => {
    expect(chip('APP', 'APP')).toBe('Definido aquí');
    expect(chip('CLIENT', 'APP')).toBe('Heredado de Aplicación');
    expect(chip('CLIENT', 'GLOBAL')).toBe('Heredado de Global');
    expect(chip('APP', 'APP', true)).toBe('Limitado por el tope global');
  });
});
