import { TestBed } from '@angular/core/testing';
import { Subject } from 'rxjs';
import {
  AdminApiService,
  CoordinateCardGenerateResponse,
  CoordinateCardStatusResponse,
} from '../../services/admin-api.service';
import { CoordinateCardComponent } from './coordinate-card.component';

it('descarta una tarjeta que llega después de seleccionar otra identidad', () => {
  const generation = new Subject<CoordinateCardGenerateResponse>();
  TestBed.configureTestingModule({
    providers: [
      {
        provide: AdminApiService,
        useValue: {
          generateCoordinateCard: () => generation,
          coordinateCardStatus: () => new Subject<CoordinateCardStatusResponse>(),
        },
      },
    ],
  });
  TestBed.overrideComponent(CoordinateCardComponent, { set: { template: '', imports: [] } });
  const fixture = TestBed.createComponent(CoordinateCardComponent);
  fixture.componentRef.setInput('userId', 'first');
  fixture.detectChanges();
  fixture.componentInstance.generate();
  fixture.componentRef.setInput('userId', 'second');
  fixture.detectChanges();
  generation.next({
    userId: 'first',
    version: 1,
    generatedAt: '',
    rows: 1,
    cols: 1,
    rowLabels: 'A',
    colStart: 1,
    valueLength: 4,
    sessionsRevoked: false,
    cells: { A1: 'private' },
  });
  expect(fixture.componentInstance.coordCard()).toBeNull();
  expect(fixture.componentInstance.coordModalOpen()).toBe(false);
  expect(fixture.componentInstance.coordBusy()).toBe(false);
  fixture.destroy();
});
