// Choices that several pages offer.
import type { BlockMode, LogMode, Preferred, TokenScope } from './api.gen.ts';

export const BLOCK_MODES: [BlockMode, string][] = [
  ['null', '0.0.0.0 and :: (recommended)'],
  ['nxdomain', 'No such name'],
  ['nodata', 'An empty answer'],
  ['refused', 'A refusal'],
  ['address', 'Addresses of your choice'],
];

export const TOKEN_SCOPES: [TokenScope, string][] = [
  ['full', 'Everything the panel can'],
  ['metrics', 'Only read metrics'],
  ['log', 'Only read the query log'],
];

export const PREFERRED: [Preferred, string][] = [
  ['auto', 'On the machine with more memory'],
  ['first', 'Of the instance with the settings'],
  ['second', 'Of the other instance'],
];

export const LOG_MODES: [LogMode, string][] = [
  ['all', 'All'],
  ['blocked', 'Only blocked ones'],
  ['off', 'None'],
];
