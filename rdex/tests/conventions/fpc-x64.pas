library cc;
{$mode objfpc}

function win64_v0: LongInt; MS_ABI_DEFAULT;
begin
  Result := LongInt(7);
end;

function win64_i1(a0: LongInt): LongInt; MS_ABI_DEFAULT;
begin
  Result := LongInt(a0 * 3);
end;

function win64_i2(a0: LongInt; a1: LongInt): LongInt; MS_ABI_DEFAULT;
begin
  Result := LongInt(a0 * 3 + a1 * 4);
end;

function win64_i3(a0: LongInt; a1: LongInt; a2: LongInt): LongInt; MS_ABI_DEFAULT;
begin
  Result := LongInt(a0 * 3 + a1 * 4 + a2 * 5);
end;

function win64_i5(a0: LongInt; a1: LongInt; a2: LongInt; a3: LongInt; a4: LongInt): LongInt; MS_ABI_DEFAULT;
begin
  Result := LongInt(a0 * 3 + a1 * 4 + a2 * 5 + a3 * 6 + a4 * 7);
end;

function win64_q2(a0: Int64; a1: LongInt): Int64; MS_ABI_DEFAULT;
begin
  Result := Int64(a0 * 3 + a1 * 4);
end;

function win64_d2(a0: Double; a1: LongInt): Double; MS_ABI_DEFAULT;
begin
  Result := a0 * 3 + a1 * 4;
end;

function win64_f2(a0: Single; a1: Single): Single; MS_ABI_DEFAULT;
begin
  Result := a0 * 3 + a1 * 4;
end;

function win64_p2(a0: Pointer; a1: LongInt): Pointer; MS_ABI_DEFAULT;
begin
  Result := Pointer(PtrUInt(a0) + PtrUInt(a1));
end;

function win64_dmix(a0: LongInt; a1: Double; a2: Single; a3: LongInt): Double; MS_ABI_DEFAULT;
begin
  Result := a0 * 3 + a1 * 4 + a2 * 5 + a3 * 6;
end;

function vectorcall_v0: LongInt; vectorcall;
begin
  Result := LongInt(7);
end;

function vectorcall_i1(a0: LongInt): LongInt; vectorcall;
begin
  Result := LongInt(a0 * 3);
end;

function vectorcall_i2(a0: LongInt; a1: LongInt): LongInt; vectorcall;
begin
  Result := LongInt(a0 * 3 + a1 * 4);
end;

function vectorcall_i3(a0: LongInt; a1: LongInt; a2: LongInt): LongInt; vectorcall;
begin
  Result := LongInt(a0 * 3 + a1 * 4 + a2 * 5);
end;

function vectorcall_i5(a0: LongInt; a1: LongInt; a2: LongInt; a3: LongInt; a4: LongInt): LongInt; vectorcall;
begin
  Result := LongInt(a0 * 3 + a1 * 4 + a2 * 5 + a3 * 6 + a4 * 7);
end;

function vectorcall_q2(a0: Int64; a1: LongInt): Int64; vectorcall;
begin
  Result := Int64(a0 * 3 + a1 * 4);
end;

function vectorcall_d2(a0: Double; a1: LongInt): Double; vectorcall;
begin
  Result := a0 * 3 + a1 * 4;
end;

function vectorcall_f2(a0: Single; a1: Single): Single; vectorcall;
begin
  Result := a0 * 3 + a1 * 4;
end;

function vectorcall_p2(a0: Pointer; a1: LongInt): Pointer; vectorcall;
begin
  Result := Pointer(PtrUInt(a0) + PtrUInt(a1));
end;

function vectorcall_dmix(a0: LongInt; a1: Double; a2: Single; a3: LongInt): Double; vectorcall;
begin
  Result := a0 * 3 + a1 * 4 + a2 * 5 + a3 * 6;
end;

exports
  win64_v0,
  win64_i1,
  win64_i2,
  win64_i3,
  win64_i5,
  win64_q2,
  win64_d2,
  win64_f2,
  win64_p2,
  win64_dmix,
  vectorcall_v0,
  vectorcall_i1,
  vectorcall_i2,
  vectorcall_i3,
  vectorcall_i5,
  vectorcall_q2,
  vectorcall_d2,
  vectorcall_f2,
  vectorcall_p2,
  vectorcall_dmix;

begin
end.
