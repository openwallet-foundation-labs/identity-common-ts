import { DateOnly, type MdlElements } from '..'

/** The elements every mDL must have (ISO/IEC 18013-5 7.2.1) */
export const mdlElements = {
  family_name: 'Doe',
  given_name: 'John',
  birth_date: new DateOnly('1990-01-01'),
  issue_date: new DateOnly('2023-09-01'),
  expiry_date: new DateOnly('2028-09-30'),
  issuing_country: 'US',
  issuing_authority: 'NY DMV',
  document_number: '01-856-5050',
  portrait: new Uint8Array([0xff, 0xd8, 0xff, 0xe0]),
  driving_privileges: [{ vehicle_category_code: 'B', issue_date: new DateOnly('2022-09-02') }],
  un_distinguishing_sign: 'USA',
} satisfies MdlElements
