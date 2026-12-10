library cc;
{$mode objfpc}

function register_v0: LongInt; register;
begin
  Result := LongInt(7);
end;

function register_i1(a0: LongInt): LongInt; register;
begin
  Result := LongInt(a0 * 3);
end;

function register_i2(a0: LongInt; a1: LongInt): LongInt; register;
begin
  Result := LongInt(a0 * 3 + a1 * 4);
end;

function register_i3(a0: LongInt; a1: LongInt; a2: LongInt): LongInt; register;
begin
  Result := LongInt(a0 * 3 + a1 * 4 + a2 * 5);
end;

function register_i5(a0: LongInt; a1: LongInt; a2: LongInt; a3: LongInt; a4: LongInt): LongInt; register;
begin
  Result := LongInt(a0 * 3 + a1 * 4 + a2 * 5 + a3 * 6 + a4 * 7);
end;

function register_q2(a0: Int64; a1: LongInt): Int64; register;
begin
  Result := Int64(a0 * 3 + a1 * 4);
end;

function register_d2(a0: Double; a1: LongInt): Double; register;
begin
  Result := a0 * 3 + a1 * 4;
end;

function register_f2(a0: Single; a1: Single): Single; register;
begin
  Result := a0 * 3 + a1 * 4;
end;

function register_p2(a0: Pointer; a1: LongInt): Pointer; register;
begin
  Result := Pointer(PtrUInt(a0) + PtrUInt(a1));
end;

function register_dmix(a0: LongInt; a1: Double; a2: Single; a3: LongInt): Double; register;
begin
  Result := a0 * 3 + a1 * 4 + a2 * 5 + a3 * 6;
end;

function pascal_v0: LongInt; pascal;
begin
  Result := LongInt(7);
end;

function pascal_i1(a0: LongInt): LongInt; pascal;
begin
  Result := LongInt(a0 * 3);
end;

function pascal_i2(a0: LongInt; a1: LongInt): LongInt; pascal;
begin
  Result := LongInt(a0 * 3 + a1 * 4);
end;

function pascal_i3(a0: LongInt; a1: LongInt; a2: LongInt): LongInt; pascal;
begin
  Result := LongInt(a0 * 3 + a1 * 4 + a2 * 5);
end;

function pascal_i5(a0: LongInt; a1: LongInt; a2: LongInt; a3: LongInt; a4: LongInt): LongInt; pascal;
begin
  Result := LongInt(a0 * 3 + a1 * 4 + a2 * 5 + a3 * 6 + a4 * 7);
end;

function pascal_q2(a0: Int64; a1: LongInt): Int64; pascal;
begin
  Result := Int64(a0 * 3 + a1 * 4);
end;

function pascal_d2(a0: Double; a1: LongInt): Double; pascal;
begin
  Result := a0 * 3 + a1 * 4;
end;

function pascal_f2(a0: Single; a1: Single): Single; pascal;
begin
  Result := a0 * 3 + a1 * 4;
end;

function pascal_p2(a0: Pointer; a1: LongInt): Pointer; pascal;
begin
  Result := Pointer(PtrUInt(a0) + PtrUInt(a1));
end;

function pascal_dmix(a0: LongInt; a1: Double; a2: Single; a3: LongInt): Double; pascal;
begin
  Result := a0 * 3 + a1 * 4 + a2 * 5 + a3 * 6;
end;

function cdecl_v0: LongInt; cdecl;
begin
  Result := LongInt(7);
end;

function cdecl_i1(a0: LongInt): LongInt; cdecl;
begin
  Result := LongInt(a0 * 3);
end;

function cdecl_i2(a0: LongInt; a1: LongInt): LongInt; cdecl;
begin
  Result := LongInt(a0 * 3 + a1 * 4);
end;

function cdecl_i3(a0: LongInt; a1: LongInt; a2: LongInt): LongInt; cdecl;
begin
  Result := LongInt(a0 * 3 + a1 * 4 + a2 * 5);
end;

function cdecl_i5(a0: LongInt; a1: LongInt; a2: LongInt; a3: LongInt; a4: LongInt): LongInt; cdecl;
begin
  Result := LongInt(a0 * 3 + a1 * 4 + a2 * 5 + a3 * 6 + a4 * 7);
end;

function cdecl_q2(a0: Int64; a1: LongInt): Int64; cdecl;
begin
  Result := Int64(a0 * 3 + a1 * 4);
end;

function cdecl_d2(a0: Double; a1: LongInt): Double; cdecl;
begin
  Result := a0 * 3 + a1 * 4;
end;

function cdecl_f2(a0: Single; a1: Single): Single; cdecl;
begin
  Result := a0 * 3 + a1 * 4;
end;

function cdecl_p2(a0: Pointer; a1: LongInt): Pointer; cdecl;
begin
  Result := Pointer(PtrUInt(a0) + PtrUInt(a1));
end;

function cdecl_dmix(a0: LongInt; a1: Double; a2: Single; a3: LongInt): Double; cdecl;
begin
  Result := a0 * 3 + a1 * 4 + a2 * 5 + a3 * 6;
end;

function stdcall_v0: LongInt; stdcall;
begin
  Result := LongInt(7);
end;

function stdcall_i1(a0: LongInt): LongInt; stdcall;
begin
  Result := LongInt(a0 * 3);
end;

function stdcall_i2(a0: LongInt; a1: LongInt): LongInt; stdcall;
begin
  Result := LongInt(a0 * 3 + a1 * 4);
end;

function stdcall_i3(a0: LongInt; a1: LongInt; a2: LongInt): LongInt; stdcall;
begin
  Result := LongInt(a0 * 3 + a1 * 4 + a2 * 5);
end;

function stdcall_i5(a0: LongInt; a1: LongInt; a2: LongInt; a3: LongInt; a4: LongInt): LongInt; stdcall;
begin
  Result := LongInt(a0 * 3 + a1 * 4 + a2 * 5 + a3 * 6 + a4 * 7);
end;

function stdcall_q2(a0: Int64; a1: LongInt): Int64; stdcall;
begin
  Result := Int64(a0 * 3 + a1 * 4);
end;

function stdcall_d2(a0: Double; a1: LongInt): Double; stdcall;
begin
  Result := a0 * 3 + a1 * 4;
end;

function stdcall_f2(a0: Single; a1: Single): Single; stdcall;
begin
  Result := a0 * 3 + a1 * 4;
end;

function stdcall_p2(a0: Pointer; a1: LongInt): Pointer; stdcall;
begin
  Result := Pointer(PtrUInt(a0) + PtrUInt(a1));
end;

function stdcall_dmix(a0: LongInt; a1: Double; a2: Single; a3: LongInt): Double; stdcall;
begin
  Result := a0 * 3 + a1 * 4 + a2 * 5 + a3 * 6;
end;

exports
  register_v0,
  register_i1,
  register_i2,
  register_i3,
  register_i5,
  register_q2,
  register_d2,
  register_f2,
  register_p2,
  register_dmix,
  pascal_v0,
  pascal_i1,
  pascal_i2,
  pascal_i3,
  pascal_i5,
  pascal_q2,
  pascal_d2,
  pascal_f2,
  pascal_p2,
  pascal_dmix,
  cdecl_v0,
  cdecl_i1,
  cdecl_i2,
  cdecl_i3,
  cdecl_i5,
  cdecl_q2,
  cdecl_d2,
  cdecl_f2,
  cdecl_p2,
  cdecl_dmix,
  stdcall_v0,
  stdcall_i1,
  stdcall_i2,
  stdcall_i3,
  stdcall_i5,
  stdcall_q2,
  stdcall_d2,
  stdcall_f2,
  stdcall_p2,
  stdcall_dmix;

begin
end.
