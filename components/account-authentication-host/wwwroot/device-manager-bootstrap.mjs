// Browser composition has no native authority. Native hosts must replace this
// entry point with their reviewed composition; never discover it from globals.
import {mountDeviceManager} from './device-manager.mjs';
mountDeviceManager();
