import { TestBed } from '@angular/core/testing';
import { of, throwError } from 'rxjs';
import { AdminApiService, PersonalData } from '../../services/admin-api.service';
import { PersonalDataComponent } from './personal-data.component';

const data = (over: Partial<PersonalData> = {}): PersonalData => ({
  displayName: 'Ana',
  phone: null,
  jobTitle: 'Jefa de obra',
  locale: 'es',
  timeZone: 'Europe/Madrid',
  hasPhoto: false,
  updatedAt: '2026-10-28T10:00:00Z',
  ...over,
});

describe('Datos personales', () => {
  const api = {
    personalData: vi.fn(),
    updatePersonalData: vi.fn(),
    photo: vi.fn(),
    setPhoto: vi.fn(),
    deletePhoto: vi.fn(),
  };
  beforeEach(() => {
    vi.resetAllMocks();
    TestBed.configureTestingModule({ providers: [{ provide: AdminApiService, useValue: api }] });
  });
  afterEach(() => TestBed.resetTestingModule());

  function setup(editable: boolean) {
    const fixture = TestBed.createComponent(PersonalDataComponent);
    fixture.componentRef.setInput('userId', 'u-1');
    fixture.componentRef.setInput('editable', editable);
    fixture.detectChanges();
    return fixture;
  }

  it('un administrador solo lee los datos y no ve el formulario', () => {
    api.personalData.mockReturnValue(of(data()));
    const f = setup(false);
    const text = f.nativeElement.textContent as string;
    expect(text).toContain('Ana');
    expect(text).toContain('Jefa de obra');
    expect(f.nativeElement.querySelector('form')).toBeNull();
  });

  it('el dueño guarda los datos y un campo vacío se envía como vacío', () => {
    api.personalData.mockReturnValue(of(data()));
    api.updatePersonalData.mockReturnValue(of(data({ jobTitle: null })));
    const f = setup(true);
    f.componentInstance.model = { ...f.componentInstance.model, jobTitle: null };
    f.componentInstance.save();
    expect(api.updatePersonalData).toHaveBeenCalledWith(
      'u-1',
      expect.objectContaining({ displayName: 'Ana', jobTitle: null }),
    );
    expect(f.componentInstance.message()).toBe('Datos guardados.');
  });

  it('carga la foto y explica los errores del servidor', () => {
    api.personalData.mockReturnValue(of(data({ hasPhoto: true })));
    api.photo.mockReturnValue(of({ contentType: 'image/jpeg', data: 'AAAA' }));
    const f = setup(true);
    expect(f.componentInstance.photo()).toBe('data:image/jpeg;base64,AAAA');
    api.updatePersonalData.mockReturnValue(throwError(() => ({ status: 400 })));
    f.componentInstance.save();
    expect(f.componentInstance.error()).toContain('formato');
    // 422 photo_image: the picture is damaged or has too many pixels (P2.24).
    api.updatePersonalData.mockReturnValue(throwError(() => ({ status: 422 })));
    f.componentInstance.save();
    expect(f.componentInstance.error()).toContain('demasiados píxeles');
  });

  it('quitar la foto la elimina de la vista', () => {
    api.personalData.mockReturnValue(of(data({ hasPhoto: true })));
    api.photo.mockReturnValue(of({ contentType: 'image/jpeg', data: 'AAAA' }));
    api.deletePhoto.mockReturnValue(of(data({ hasPhoto: false })));
    const f = setup(true);
    f.componentInstance.removePhoto();
    expect(f.componentInstance.photo()).toBeNull();
    expect(f.componentInstance.message()).toBe('Foto eliminada.');
  });
});
