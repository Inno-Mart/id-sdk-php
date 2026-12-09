<?php

use Illuminate\Support\Facades\Route;
use InnoId\Laravel\Http\InnoIdController;

Route::prefix(config('innoid.prefix', 'auth/innoid'))->group(function () {
    Route::middleware(config('innoid.middleware', ['web']))->group(function () {
        Route::get('login', [InnoIdController::class, 'login'])->name('innoid.login');
        Route::get('callback', [InnoIdController::class, 'callback'])->name('innoid.callback');
        Route::post('logout', [InnoIdController::class, 'logout'])->name('innoid.logout');
    });
    // Server-to-server: no session, no CSRF.
    Route::post('backchannel', [InnoIdController::class, 'backchannel'])->name('innoid.backchannel');
    Route::post('events', [InnoIdController::class, 'events'])->name('innoid.events');
});
